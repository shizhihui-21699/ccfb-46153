package com.taxguard.demo;

import com.taxguard.Guard;
import com.taxguard.GuardEvent;
import com.taxguard.GuardException;
import com.taxguard.Hex;
import com.taxguard.TrustedCrypto;

import java.security.MessageDigest;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Security;
import java.util.ArrayList;
import java.util.List;

/**
 * 端到端攻防演练。
 *
 * 场景一：厂商库加载即插队 —— 证明显式 Provider 路由免疫顺序污染，且看门狗能告警。
 * 场景二：运行期再次重排/摘除可信提供者 —— 证明快照 diff 捕获、fail-closed 生效。
 * 场景三：运行期篡改（模拟 SPI 输出被污染）—— 证明 KAT 自检发现“对象没换、输出变了”。
 * 场景四：厂商开票 SDK 全程照常 —— 证明加固对厂商功能零影响。
 *
 * 运行（见 build.sh）：
 *   java -javaagent:dist/tax-crypto-guard.jar -cp build/classes com.taxguard.demo.AttackDemo
 */
public final class AttackDemo {

    private static final List<GuardEvent> EVENTS = new ArrayList<>();
    private static final String FIPS_ABC =
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    public static void main(String[] args) throws Exception {
        Guard guard = Guard.bootstrap();
        guard.addListener(EVENTS::add);

        section("基线：框架启动后，可信运算功能正常");
        byte[] d = TrustedCrypto.sha256("abc".getBytes());
        System.out.println("  可信 SHA-256(abc) = " + Hex.encode(d));
        System.out.println("  与 FIPS 180-4 一致: " + Hex.encode(d).equals(FIPS_ABC));
        byte[] r1 = TrustedCrypto.randomBytes(16);
        byte[] r2 = TrustedCrypto.randomBytes(16);
        System.out.println("  可信 DRBG 两次输出不同: "
                + !MessageDigest.isEqual(r1, r2));

        scenario1_providerReorder();
        scenario3_runtimeTamper(guard);
        scenario2_removeTrustedProvider();
        scenario4_vendorUnaffected();

        section("全程 Guard 事件汇总");
        EVENTS.forEach(e -> System.out.println("  " + e));
        guard.shutdown();
    }

    // ------------------------------------------------------------------
    // 场景一：插队污染
    // ------------------------------------------------------------------

    private static void scenario1_providerReorder() throws Exception {
        section("场景一：厂商库加载，EVILTAX 提供者插到列表最前面");
        EvilVendorProvider.install();
        printProviderOrder();

        System.out.println("  -- 未受保护的单参数调用（跟随顺序）已被劫持 --");
        MessageDigest naive = MessageDigest.getInstance("SHA-256");
        System.out.println("  默认 SHA-256 提供者 = " + naive.getProvider().getName()
                + "，输出 = " + Hex.encode(naive.digest("abc".getBytes())));

        System.out.println("  -- 框架网关的同一算法仍命中可信实现 --");
        MessageDigest guarded = TrustedCrypto.digest("SHA-256");
        String out = Hex.encode(guarded.digest("abc".getBytes()));
        System.out.println("  网关 SHA-256 提供者 = " + guarded.getProvider().getName()
                + "，输出 = " + out);
        System.out.println("  输出仍与 FIPS 一致: " + out.equals(FIPS_ABC));

        System.out.println("  -- 框架随机数来源不随默认提供者变化 --");
        SecureRandom trustedRng = TrustedCrypto.rng();
        System.out.println("  网关 RNG 类 = " + trustedRng.getClass().getName()
                + "，提供者 = " + trustedRng.getProvider().getName());

        // 等看门狗跑一轮
        Thread.sleep(900);
        System.out.println("  -- 看门狗对插队动作的检测 --");
        EVENTS.stream()
                .filter(e -> e.code().contains("UNTRUSTED_PROVIDER"))
                .forEach(e -> System.out.println("  " + e));
    }

    // ------------------------------------------------------------------
    // 场景二：运行期摘除可信提供者（演示列表级攻击的检测与闭环节点）
    // ------------------------------------------------------------------

    private static void scenario2_removeTrustedProvider() throws Exception {
        section("场景二：运行期再下黑手——摘除可信提供者 SunRsaSign");
        int before = EVENTS.size();
        Security.removeProvider("SunRsaSign");
        Guard.get().verifyNow(); // 不等轮询，立刻检查
        Thread.sleep(200);

        EVENTS.subList(before, EVENTS.size()).forEach(e -> System.out.println("  " + e));
        System.out.println("  Guard 失守状态 = " + Guard.get().isCompromised());

        System.out.println("  -- fail-closed 闸门：即使有人此刻请求网关，也一律拒绝 --");
        try {
            TrustedCrypto.sha256("abc".getBytes());
            System.out.println("  错误：失守后网关仍放行！");
        } catch (GuardException e) {
            System.out.println("  已拦截: " + e.getMessage());
        }
        try {
            TrustedCrypto.randomBytes(16);
            System.out.println("  错误：失守后随机数仍放行！");
        } catch (GuardException e) {
            System.out.println("  已拦截: " + e.getMessage());
        }
        System.out.println("  （生产处置：告警上送 SIEM，按预案终止会话或 halt JVM；"
                + "恢复可信提供者后需重启进程并重新全量 KAT）");

        section("附加演示：同一算法名在不同提供者下的行为差异");
        // EVILTAX 与 SUN 都登记了 SHA-256，但输出语义完全不同
        MessageDigest evil = MessageDigest.getInstance("SHA-256",
                Security.getProvider(EvilVendorProvider.NAME));
        MessageDigest sun = MessageDigest.getInstance("SHA-256",
                Security.getProvider("SUN"));
        byte[] input = "abc".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        System.out.println("  EVILTAX.SHA-256(abc) = " + Hex.encode(evil.digest(input)));
        System.out.println("  SUN.SHA-256(abc)     = " + Hex.encode(sun.digest(input))
                + "（FIPS 标准答案）");
        System.out.println("  网关的固定路由保证业务永远只看到第二种行为");
    }

    // ------------------------------------------------------------------
    // 场景三：运行期 KAT 抓“对象没换、输出被污染”（此时 Guard 仍处于开放状态）
    // ------------------------------------------------------------------

    private static void scenario3_runtimeTamper(Guard guard) throws Exception {
        section("场景三：运行期实现被热替换——对象身份不变，输出被污染");
        int before = EVENTS.size();

        // 注入“被篡改的标准答案”：等价于恶意代码改了可信 SPI 的输出，
        // 使实际值偏离固化向量
        com.taxguard.KnownAnswerTests.injectTamperedDigestVectorForDrill("00".repeat(32));
        guard.verifyNow();
        Thread.sleep(100);

        List<GuardEvent> katEvents = EVENTS.subList(before, EVENTS.size());
        katEvents.stream()
                .filter(e -> "RUNTIME_KAT_FAILED".equals(e.code()))
                .forEach(e -> System.out.println("  " + e));
        boolean detected = katEvents.stream()
                .anyMatch(e -> "RUNTIME_KAT_FAILED".equals(e.code()));
        System.out.println("  运行期 KAT 检出输出污染: " + detected);
        System.out.println("  Guard 已进入 fail-closed: " + guard.isCompromised());

        // 恢复演练钩子（证明是临时注入，不影响后续其他自检项的语义说明）
        com.taxguard.KnownAnswerTests.resetDrillInjections();

        long falseAlarmsBeforeTamper = EVENTS.stream()
                .limit(before)
                .filter(e -> "RUNTIME_KAT_FAILED".equals(e.code())).count();
        System.out.println("  污染发生前 RUNTIME_KAT_FAILED 事件数 = "
                + falseAlarmsBeforeTamper + "（0 = 零误报）");
    }

    // ------------------------------------------------------------------
    // 场景四：厂商开票功能不受影响
    // ------------------------------------------------------------------

    private static void scenario4_vendorUnaffected() throws Exception {
        section("场景四：厂商开票 SDK 全程照常（框架不摘除/不重排任何提供者）");
        for (String invoiceNo : List.of("INV-2026-0001", "INV-2026-0002")) {
            String digest = VendorInvoiceSdk.issueInvoice(invoiceNo);
            System.out.println("  发票 " + invoiceNo + " 开票成功，摘要=" + digest.substring(0, 24) + "...");
        }
        byte[] vr = VendorInvoiceSdk.vendorRandom(8);
        System.out.println("  厂商库内部随机数调用成功（其可预测性是它自己的实现）: "
                + Hex.encode(vr));
        System.out.println("  EVILTAX 仍在提供者列表中: "
                + (Security.getProvider(EvilVendorProvider.NAME) != null));
    }

    // ------------------------------------------------------------------

    private static void printProviderOrder() {
        System.out.println("  当前提供者顺序:");
        Provider[] all = Security.getProviders();
        for (int i = 0; i < all.length; i++) {
            System.out.printf("    %d. %s (%s)%n", i + 1, all[i].getName(),
                    all[i].getClass().getName());
        }
    }

    private static void section(String title) {
        System.out.println();
        System.out.println("================ " + title + " ================");
    }
}
