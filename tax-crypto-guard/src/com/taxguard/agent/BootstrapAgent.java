package com.taxguard.agent;

import com.taxguard.Guard;
import com.taxguard.GuardException;

import java.lang.instrument.Instrumentation;

/**
 * 启动代理：在 JVM 启动阶段、应用 main 之前完成 Guard.bootstrap()。
 *
 * 用法：
 *   java -javaagent:tax-crypto-guard.jar -jar client.jar
 *
 * 为什么需要 agent：厂商库可能在类的 static 初始化块里调用
 * Security.insertProviderAt(...) 抢占提供者位置。Agent 的 premain 在
 * 任何应用类（含厂商库）加载之前执行，保证可信身份核验与全量 KAT
 * 先于污染动作发生。即使污染先发生，显式 Provider 路由仍然免疫，
 * 但“启动即干净基线”能让快照 diff 精确捕捉到后续每一次变更。
 *
 * 无法使用 -javaagent 时，退而求其次：在客户端 main() 的第一行
 * 调用 Guard.bootstrap()（见 README 的集成说明）。
 */
public final class BootstrapAgent {

    private BootstrapAgent() {}

    public static void premain(String agentArgs, Instrumentation inst) {
        bootstrap();
    }

    public static void premain(String agentArgs) {
        bootstrap();
    }

    public static void agentmain(String agentArgs, Instrumentation inst) {
        // 支持运行期附加（attach）：仅当尚未引导时补做，避免重复初始化
        if (!Guard.isReady()) {
            bootstrap();
        }
    }

    private static void bootstrap() {
        try {
            Guard.bootstrap();
        } catch (GuardException e) {
            // 启动阶段自检失败属于致命错误：直接终止 JVM，绝不让客户端带伤运行
            System.err.println("[taxguard] 启动自检失败，终止启动: " + e.getMessage());
            e.printStackTrace(System.err);
            Runtime.getRuntime().halt(91);
        }
    }
}
