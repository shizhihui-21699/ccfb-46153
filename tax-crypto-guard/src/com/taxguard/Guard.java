package com.taxguard;

import java.security.SecureRandom;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 加固框架的中央门面与状态机。
 *
 * 生命周期：
 *   bootstrap()（启动早期、厂商库静态初始化之前调用一次）
 *     -> 解析并核验可信提供者
 *     -> 全量 KAT
 *     -> 实例化生产 DRBG 并做健康检查
 *     -> 启动看门狗
 *
 * 失守语义：
 *   一旦出现 CRITICAL 事件，{@link #requireOpen()} 开始抛 GuardException，
 *   所有网关密码调用 fail-closed；WARNING 只告警不阻断。
 *   failClosed=false 时降级为“只告警”，仅用于排查，不建议生产使用。
 *
 * 对厂商库零影响：本框架不删除、不重排（默认）任何提供者，厂商开票 API 的
 * JCA 调用路径完全不变。
 */
public final class Guard {

    private static volatile Guard instance;

    private final GuardConfig config;
    private final TrustedProviders providers;
    private final SecureRandom drbg;
    private final Watchdog.Listeners listeners = new Watchdog.Listeners();
    private final AtomicBoolean compromised = new AtomicBoolean(false);
    private final Watchdog watchdog;
    private volatile GuardEvent firstCritical;

    private Guard(GuardConfig config, TrustedProviders providers, SecureRandom drbg) {
        this.config = config;
        this.providers = providers;
        this.drbg = drbg;
        // 默认监听器：stderr 结构化输出，便于与客户端既有日志采集对接
        this.listeners.add(e -> System.err.println("[taxguard] " + e));
        this.watchdog = new Watchdog(this, config);
    }

    /** 启动引导。重复调用返回同一实例。 */
    public static Guard bootstrap() throws GuardException {
        Guard existing = instance;
        if (existing != null) {
            return existing;
        }
        synchronized (Guard.class) {
            if (instance != null) {
                return instance;
            }
            GuardConfig cfg = GuardConfig.fromSystemProperties();
            TrustedProviders tp = TrustedProviders.bootstrap(cfg);

            // 全量 KAT：任一失败直接拒绝启动
            List<KnownAnswerTests.Result> kat = KnownAnswerTests.runAll(tp);
            kat.forEach(r -> System.err.println("[taxguard] " + r));
            KnownAnswerTests.assertAllPassed(kat);

            // 生产随机数：可信 SUN 的 DRBG
            SecureRandom rng = RngHealth.newTrustedDrbg(tp, cfg.getDrbgStrength());
            RngHealth.Check rngCheck = RngHealth.runAll(rng, cfg.getRngSampleSize());
            System.err.println("[taxguard] " + rngCheck);
            if (!rngCheck.passed()) {
                throw new GuardException("启动 RNG 健康检查失败: " + rngCheck);
            }

            Guard g = new Guard(cfg, tp, rng);
            instance = g;
            g.watchdog.start();
            System.err.println("[taxguard] 加固框架已启动，" + cfg);
            return g;
        }
    }

    public static Guard get() throws GuardException {
        Guard g = instance;
        if (g == null) {
            throw new GuardException("Guard 尚未 bootstrap，关键密码运算被拒绝");
        }
        return g;
    }

    public static boolean isReady() {
        return instance != null;
    }

    /** 网关每次取密码原语前的闸门。 */
    public void requireOpen() throws GuardException {
        if (compromised.get()) {
            throw new GuardException("可信密码环境已失守，fail-closed 拒绝服务。首个事件: "
                    + firstCritical);
        }
    }

    public boolean isCompromised() {
        return compromised.get();
    }

    public GuardEvent firstCriticalEvent() {
        return firstCritical;
    }

    public TrustedProviders providers() {
        return providers;
    }

    public SecureRandom drbg() {
        return drbg;
    }

    public GuardConfig config() {
        return config;
    }

    public void addListener(java.util.function.Consumer<GuardEvent> listener) {
        listeners.add(listener);
    }

    /** 业务关键节点前可手动触发一轮完整检查。 */
    public void verifyNow() {
        watchdog.tickOnce();
    }

    /** 仅供看门狗调用的事件分发入口。 */
    void dispatch(GuardEvent event) {
        listeners.publish(event);
        if (event.severity() == GuardEvent.Severity.CRITICAL
                && compromised.compareAndSet(false, true)) {
            firstCritical = event;
            System.err.println("[taxguard] *** 已进入 fail-closed 状态 ***");
        }
    }

    /** 进程退出/测试清理用。 */
    public void shutdown() {
        watchdog.stop();
    }
}
