package com.taxguard.demo;

import com.taxguard.RngHealth;

import java.security.SecureRandom;

/**
 * 单独验证 RNG 健康检查对可预测随机源的检出能力。
 *
 * 直接对演练用的 EvilRNG（计数器递增）跑四项检测，预期全部失败并给出原因；
 * 同时对可信 DRBG 跑同样检测作为对照，预期通过。
 */
public final class RngHealthCheckDemo {

    public static void main(String[] args) throws Exception {
        System.out.println("== 对照一：可信 DRBG（SUN/java.base）应通过 ==");
        SecureRandom drbg = SecureRandom.getInstance(
                "DRBG",
                java.security.DrbgParameters.instantiation(
                        256, java.security.DrbgParameters.Capability.PR_AND_RESEED, null),
                java.security.Security.getProvider("SUN"));
        System.out.println("  " + RngHealth.runAll(drbg, 256));

        System.out.println();
        System.out.println("== 对照二：模拟厂商可预测 RNG（计数器递增）应被抓出 ==");
        EvilVendorProvider.install();
        SecureRandom evil = SecureRandom.getInstance(
                "EvilRNG", java.security.Security.getProvider(EvilVendorProvider.NAME));

        byte[] sample = new byte[256];
        evil.nextBytes(sample);
        System.out.println("  " + RngHealth.noRepeatedBlocks(sample));
        System.out.println("  " + RngHealth.byteFrequency(sample));
        System.out.println("  " + RngHealth.distinctSeeds(evil));
        System.out.println("  " + RngHealth.longRunLimit(sample));

        RngHealth.Check overall;
        try {
            overall = RngHealth.runAll(evil, 256);
        } catch (Exception e) {
            overall = new RngHealth.Check("RNG 健康检查(综合)", false, e.toString());
        }
        System.out.println("  综合判定: " + overall);
        if (overall.passed()) {
            throw new AssertionError("可预测 RNG 必须被健康检查拦截");
        }
        System.out.println();
        System.out.println("结论：可预测/退化随机源在统计与结构检测下无法伪装成可信 DRBG。");
    }
}
