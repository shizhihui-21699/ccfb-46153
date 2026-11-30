package com.taxguard;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 运行期完整性看门狗。
 *
 * 职责：周期性执行三类检查并把事件分发给监听器。
 *   1) TrustedProviders.recheck() —— 全局提供者列表快照 diff + 身份锚点复核；
 *   2) KnownAnswerTests 轻量 KAT —— 捕获“对象没换、输出被污染”；
 *   3) RngHealth —— 生产 DRBG 的输出健康检测。
 *
 * 任何 CRITICAL 事件都会 trip Guard 的 fail-closed 开关；WARNING 仅告警。
 * 轮询而不是挂 JCA 内部钩子，是因为 Security 类没有提供提供者变更回调，
 * 且轮询模型对攻击者透明、无法被反向摘除（线程与状态由本框架持有强引用）。
 */
final class Watchdog {

    private final Guard guard;
    private final GuardConfig config;
    private final Thread thread;
    private final AtomicBoolean stopped = new AtomicBoolean(false);

    Watchdog(Guard guard, GuardConfig config) {
        this.guard = guard;
        this.config = config;
        this.thread = new Thread(this::loop, "taxguard-watchdog");
        this.thread.setDaemon(true);
    }

    void start() {
        if (config.getWatchdogMs() > 0) {
            thread.start();
        }
    }

    void stop() {
        stopped.set(true);
        thread.interrupt();
    }

    /** 立即执行一轮检查（演示/测试/业务关键节点前可手动调用）。 */
    void tickOnce() {
        runTick();
    }

    private void loop() {
        while (!stopped.get()) {
            try {
                Thread.sleep(config.getWatchdogMs());
                runTick();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            } catch (Throwable t) {
                // 看门狗自身绝不能因异常静默死亡
                guard.dispatch(new GuardEvent(GuardEvent.Severity.CRITICAL,
                        "WATCHDOG_ERROR", String.valueOf(t)));
            }
        }
    }

    private void runTick() {
        List<GuardEvent> events = guard.providers().recheck();
        for (GuardEvent e : events) {
            guard.dispatch(e);
        }

        // 失守后快速 KAT/RNG 检查的闸门会直接抛 GuardException；
        // 此时状态已经是 fail-closed，跳过即可，避免每轮产生噪声堆栈
        if (guard.isCompromised()) {
            return;
        }

        for (KnownAnswerTests.Result r :
                KnownAnswerTests.runQuickSubset(guard.providers())) {
            if (!r.passed()) {
                guard.dispatch(new GuardEvent(GuardEvent.Severity.CRITICAL,
                        "RUNTIME_KAT_FAILED", r.toString()));
            }
        }

        RngHealth.Check rng = RngHealth.runAll(guard.drbg(), config.getRngSampleSize());
        if (!rng.passed()) {
            guard.dispatch(new GuardEvent(GuardEvent.Severity.CRITICAL,
                    "RNG_HEALTH_FAILED", rng.toString()));
        }
    }

    /** 监听器集合：默认把事件打到 stderr，业务侧可追加审计/SIEM 上报实现。 */
    static final class Listeners {
        private final CopyOnWriteArrayList<java.util.function.Consumer<GuardEvent>> all =
                new CopyOnWriteArrayList<>();

        void add(java.util.function.Consumer<GuardEvent> l) {
            all.add(l);
        }

        void publish(GuardEvent e) {
            for (java.util.function.Consumer<GuardEvent> l : all) {
                try {
                    l.accept(e);
                } catch (Throwable ignored) {
                    // 单个监听器故障不影响其他监听器与主流程
                }
            }
        }
    }
}
