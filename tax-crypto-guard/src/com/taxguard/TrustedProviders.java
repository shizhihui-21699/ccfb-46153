package com.taxguard;

import java.security.Provider;
import java.security.Security;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * 可信 JCA 提供者的唯一事实来源（single source of truth）。
 *
 * 核心设计：
 * 1. 可信范围只包含运行时镜像内的四个内置提供者。它们分属三个运行时模块
 *    （SUN/SunRsaSign 在 java.base，SunEC 在 jdk.crypto.ec，SunJCE 在
 *    jdk.crypto.cryptoki），全部由 JDK 镜像签名与封装；模块系统保证
 *    classpath/modulepath 上的恶意 jar 无法声明同名模块冒名顶替。
 *    “模块名 + 实现类全限定名 + 模块类加载器(platform/null)” 构成不可伪造的身份锚点。
 * 2. 启动时把可信 Provider 对象解析并缓存为强引用。之后所有密码调用使用
 *    {@code getInstance(alg, provider)} 双参数形式，直接传入缓存对象 ——
 *    JCA 不会再做基于顺序的搜索，运行期任何 insertProviderAt/removeProvider
 *    都无法把我们的调用重定向到恶意提供者。
 * 3. 每次取用都重新校验缓存对象的身份；后台看门狗再对 Security 全局列表做快照 diff。
 */
public final class TrustedProviders {

    /** JCA 引擎类型，仅列出本框架实际代理的引擎。 */
    public enum Engine {
        MESSAGE_DIGEST("MessageDigest"),
        SECURE_RANDOM("SecureRandom"),
        SIGNATURE("Signature"),
        CIPHER("Cipher"),
        MAC("Mac"),
        KEY_FACTORY("KeyFactory"),
        KEY_PAIR_GENERATOR("KeyPairGenerator"),
        KEY_GENERATOR("KeyGenerator");

        private final String jcaType;

        Engine(String jcaType) {
            this.jcaType = jcaType;
        }

        public String jcaType() {
            return jcaType;
        }
    }

    /** 可信提供者身份描述符：名称、实现类、允许所属的运行时模块、承担的引擎。 */
    private record Descriptor(String name, String implClass,
                              java.util.Set<String> allowedModules, Engine... engines) {}

    /**
     * 运行时镜像内置提供者的固定身份。implClass 是各提供者在现代 OpenJDK（9+）
     * 中的实现类，不随小版本变化；模块归属在不同 JDK 发行版间存在差异
     * （例如 SunJCE 在标准 OpenJDK 属 jdk.crypto.cryptoki，部分发行版打进 java.base），
     * 因此模块用允许集合表达，再叠加实现类名与加载器锚定。若未来 JDK 改名，
     * 启动自检会快速失败（fail-closed）而不是静默放行。
     */
    private static final Map<String, Descriptor> TRUSTED = new LinkedHashMap<>();

    static {
        TRUSTED.put("SUN", new Descriptor("SUN",
                "sun.security.provider.Sun", java.util.Set.of("java.base"),
                Engine.MESSAGE_DIGEST, Engine.SECURE_RANDOM,
                Engine.KEY_PAIR_GENERATOR, Engine.KEY_FACTORY));
        TRUSTED.put("SunRsaSign", new Descriptor("SunRsaSign",
                "sun.security.rsa.SunRsaSign", java.util.Set.of("java.base"),
                Engine.SIGNATURE, Engine.KEY_PAIR_GENERATOR, Engine.KEY_FACTORY));
        TRUSTED.put("SunEC", new Descriptor("SunEC",
                "sun.security.ec.SunEC",
                java.util.Set.of("jdk.crypto.ec", "java.base"),
                Engine.SIGNATURE, Engine.KEY_PAIR_GENERATOR, Engine.KEY_FACTORY));
        TRUSTED.put("SunJCE", new Descriptor("SunJCE",
                "com.sun.crypto.provider.SunJCE",
                java.util.Set.of("jdk.crypto.cryptoki", "java.base"),
                Engine.CIPHER, Engine.MAC, Engine.KEY_GENERATOR, Engine.KEY_FACTORY));
    }

    /** 允许的运行时模块白名单，全部属于 JDK 镜像而非应用 classpath。 */
    private static final java.util.Set<String> TRUSTED_MODULES =
            java.util.Set.of("java.base", "jdk.crypto.ec", "jdk.crypto.cryptoki");

    /** 算法 → 可信提供者名 的固定路由表，杜绝同名算法在不同提供者下的行为差异问题。 */
    private static final Map<String, String> ALGORITHM_ROUTES = new LinkedHashMap<>();

    static {
        // 摘要
        ALGORITHM_ROUTES.put("SHA-256", "SUN");
        ALGORITHM_ROUTES.put("SHA-384", "SUN");
        ALGORITHM_ROUTES.put("SHA-512", "SUN");
        // 随机数
        ALGORITHM_ROUTES.put("DRBG", "SUN");
        ALGORITHM_ROUTES.put("SHA1PRNG", "SUN");
        // 签名
        ALGORITHM_ROUTES.put("SHA256withRSA", "SunRsaSign");
        ALGORITHM_ROUTES.put("SHA384withRSA", "SunRsaSign");
        ALGORITHM_ROUTES.put("SHA512withRSA", "SunRsaSign");
        ALGORITHM_ROUTES.put("RSASSA-PSS", "SunRsaSign");
        ALGORITHM_ROUTES.put("SHA256withECDSA", "SunEC");
        ALGORITHM_ROUTES.put("SHA384withECDSA", "SunEC");
        ALGORITHM_ROUTES.put("SHA512withECDSA", "SunEC");
        ALGORITHM_ROUTES.put("Ed25519", "SunEC");        // 对称加密 / MAC
        ALGORITHM_ROUTES.put("AES/GCM/NoPadding", "SunJCE");
        ALGORITHM_ROUTES.put("HmacSHA256", "SunJCE");
        ALGORITHM_ROUTES.put("HmacSHA384", "SunJCE");
        ALGORITHM_ROUTES.put("HmacSHA512", "SunJCE");
        // 密钥物料工厂
        ALGORITHM_ROUTES.put("RSA", "SunRsaSign");
        ALGORITHM_ROUTES.put("EC", "SunEC");
        ALGORITHM_ROUTES.put("AES", "SunJCE");
    }

    private final Map<String, Provider> resolved;
    private volatile List<String> snapshot;

    private TrustedProviders(Map<String, Provider> resolved) {
        this.resolved = Collections.unmodifiableMap(resolved);
        this.snapshot = takeSnapshot();
    }

    /**
     * 启动引导：解析并核验全部可信提供者。任何一个身份不成立都直接抛异常，
     * 让客户端在启动阶段快速失败，而不是带着被污染的环境继续运行。
     */
    public static TrustedProviders bootstrap(GuardConfig config) throws GuardException {
        Map<String, Provider> resolved = new LinkedHashMap<>();
        List<GuardEvent> events = new ArrayList<>();

        for (Descriptor d : TRUSTED.values()) {
            Provider p = Security.getProvider(d.name());
            verifyIdentity(d, p, events);
            resolved.put(d.name(), p);
        }
        if (!events.isEmpty()) {
            throw new GuardException("可信提供者启动身份核验失败: " + events);
        }

        TrustedProviders tp = new TrustedProviders(resolved);

        if (config.isReorderProviders()) {
            // 可选加固：把可信提供者前置。默认关闭 —— 不改变厂商库观察到的环境。
            // 注意：即使不前置，显式 Provider 对象路由也不受顺序影响。
            int pos = 1;
            for (String name : TRUSTED.keySet()) {
                Security.insertProviderAt(resolved.get(name), pos++);
            }
            tp.snapshot = TrustedProviders.takeSnapshot();
        }
        return tp;
    }

    /**
     * 取用一个已核验的可信提供者，并用固定路由表约束算法归属。
     * 每次调用都重新验证缓存对象身份（成本仅几次字段比较），防止对象被运行期篡改后继续使用。
     */
    public Provider require(Engine engine, String algorithm) throws GuardException {
        String providerName = ALGORITHM_ROUTES.get(algorithm);
        if (providerName == null) {
            throw new GuardException("算法不在可信路由表中，拒绝执行: " + algorithm
                    + "（如需支持必须先评估并显式登记路由）");
        }
        Descriptor d = TRUSTED.get(providerName);
        if (!Arrays.asList(d.engines()).contains(engine)) {
            throw new GuardException("提供者 " + providerName + " 未登记承担 "
                    + engine.jcaType() + "/" + algorithm + "，拒绝执行");
        }
        Provider p = resolved.get(providerName);
        verifyIdentity(d, p, new ArrayList<>()); // 身份漂移直接抛 GuardException

        Provider.Service svc = p.getService(engine.jcaType(), algorithm);
        if (svc == null) {
            throw new GuardException("可信提供者 " + providerName
                    + " 上不存在服务 " + engine.jcaType() + "/" + algorithm);
        }
        return p;
    }

    /**
     * 运行期复核：
 *   - 对每个缓存的可信提供者重新做身份核验；
 *   - 对 Security 全局提供者列表做快照 diff，捕捉增/删/换。
     */
    public synchronized List<GuardEvent> recheck() {
        List<GuardEvent> events = new ArrayList<>();

        for (Descriptor d : TRUSTED.values()) {
            Provider current = Security.getProvider(d.name());
            if (current == null) {
                events.add(new GuardEvent(GuardEvent.Severity.CRITICAL,
                        "TRUSTED_PROVIDER_REMOVED",
                        "可信提供者已从 Security 列表移除: " + d.name()));
                continue;
            }
            if (current != resolved.get(d.name())) {
                events.add(new GuardEvent(GuardEvent.Severity.CRITICAL,
                        "TRUSTED_PROVIDER_REPLACED",
                        "Security 列表中的 " + d.name()
                                + " 已不是启动时核验过的对象，疑似被同名顶替"));
            }
            try {
                verifyIdentity(d, current, events);
            } catch (GuardException e) {
                events.add(new GuardEvent(GuardEvent.Severity.CRITICAL,
                        "TRUSTED_IDENTITY_FAILED", e.getMessage()));
            }
        }

        List<String> now = takeSnapshot();
        List<String> before = snapshot;
        for (String entry : now) {
            if (!before.contains(entry)) {
                String name = entry.split("@", 2)[0];
                GuardEvent.Severity sev = TRUSTED.containsKey(name)
                        ? GuardEvent.Severity.CRITICAL
                        : GuardEvent.Severity.WARNING;
                events.add(new GuardEvent(sev,
                        TRUSTED.containsKey(name) ? "TRUSTED_PROVIDER_ADDED"
                                                  : "UNTRUSTED_PROVIDER_ADDED",
                        "检测到新提供者登记: " + entry));
            }
        }
        for (String entry : before) {
            if (!now.contains(entry)) {
                String name = entry.split("@", 2)[0];
                GuardEvent.Severity sev = TRUSTED.containsKey(name)
                        ? GuardEvent.Severity.CRITICAL
                        : GuardEvent.Severity.WARNING;
                events.add(new GuardEvent(sev,
                        TRUSTED.containsKey(name) ? "TRUSTED_PROVIDER_REMOVED"
                                                  : "UNTRUSTED_PROVIDER_REMOVED",
                        "检测到提供者被移除: " + entry));
            }
        }
        snapshot = now;
        return events;
    }

    /**
     * 身份锚点核验：名称 + 实现类 + 运行时模块白名单 + 非应用类加载器，四项必须全部成立。
     * java.base 的类由引导加载器（null）加载；jdk.crypto.* 的类由平台类加载器加载，
     * 两者都不可能来自应用 classpath/modulepath。
     */
    private static void verifyIdentity(Descriptor d, Provider p, List<GuardEvent> sink)
            throws GuardException {
        if (p == null) {
            throw new GuardException("可信提供者缺失: " + d.name());
        }
        if (!d.name().equals(p.getName())) {
            throw new GuardException("提供者名称不符: 期望 " + d.name() + " 实际 " + p.getName());
        }
        String actualClass = p.getClass().getName();
        if (!d.implClass().equals(actualClass)) {
            throw new GuardException("提供者实现类不符: " + d.name()
                    + " 期望 " + d.implClass() + " 实际 " + actualClass);
        }
        Module mod = p.getClass().getModule();
        if (!mod.isNamed() || !TRUSTED_MODULES.contains(mod.getName())
                || !d.allowedModules().contains(mod.getName())) {
            throw new GuardException("提供者不在可信运行时模块内: " + d.name()
                    + " 允许模块 " + d.allowedModules()
                    + " 实际模块 " + (mod.isNamed() ? mod.getName() : "<unnamed>"));
        }
        ClassLoader loader = p.getClass().getClassLoader();
        ClassLoader platformLoader = ClassLoader.getPlatformClassLoader();
        if (loader != null && loader != platformLoader) {
            throw new GuardException("提供者由应用类加载器加载，不可信: " + d.name()
                    + " 加载器=" + loader);
        }
    }

    /** 快照条目格式：名称@实现类@模块，同名顶替会因实现类/模块不同而暴露。 */
    private static List<String> takeSnapshot() {
        List<String> out = new ArrayList<>();
        for (Provider p : Security.getProviders()) {
            Module m = p.getClass().getModule();
            out.add(p.getName() + "@" + p.getClass().getName()
                    + "@" + (m.isNamed() ? m.getName() : "<unnamed>"));
        }
        return Collections.unmodifiableList(out);
    }

    public Map<String, Provider> resolvedView() {
        return resolved;
    }

    public static boolean isTrustedName(String name) {
        return TRUSTED.containsKey(Objects.requireNonNull(name));
    }
}
