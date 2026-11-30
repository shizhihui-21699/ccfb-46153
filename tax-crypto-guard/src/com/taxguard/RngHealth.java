package com.taxguard;

import java.security.DrbgParameters;
import java.security.SecureRandom;
import java.security.SecureRandomParameters;
import java.util.Arrays;

/**
 * 生产随机数（默认 DRBG/SUN）的健康检查。
 *
 * 三层防线中的最后一层：
 *   1) 提供者身份锚点（java.base 模块 + 实现类）—— 挡住同名顶替；
 *   2) SHA1PRNG 确定性 KAT —— 挡住 SPI 被换；
 *   3) 本类：对 DRBG 实际输出做结构与统计检测 —— 挡住“身份没换但输出可预测”的
 *      极端篡改（例如演示用的递增/常量型伪随机）。统计检测不能证明随机源安全，
 *      但对可预测/退化实现有高检出率，且零依赖、毫秒级。
 */
public final class RngHealth {

    private RngHealth() {}

    public record Check(String name, boolean passed, String detail) {
        @Override
        public String toString() {
            return (passed ? "PASS " : "FAIL ") + name + (passed ? "" : " -> " + detail);
        }
    }

    /** 用可信 SUN 提供者实例化生产级 DRBG（256 位强度、支持预测抵抗与重新播种）。 */
    public static SecureRandom newTrustedDrbg(TrustedProviders tp, int strength) throws GuardException {
        SecureRandomParameters params = DrbgParameters.instantiation(
                strength, DrbgParameters.Capability.PR_AND_RESEED, null);
        try {
            return SecureRandom.getInstance("DRBG", params,
                    tp.require(TrustedProviders.Engine.SECURE_RANDOM, "DRBG"));
        } catch (GuardException e) {
            throw e;
        } catch (Exception e) {
            throw new GuardException("可信 DRBG 实例化失败", e);
        }
    }

    public static Check runAll(SecureRandom drbg, int sampleSize) {
        byte[] sample = new byte[sampleSize];
        drbg.nextBytes(sample);

        Check c1 = noRepeatedBlocks(sample);
        if (!c1.passed()) return c1;
        Check c2 = byteFrequency(sample);
        if (!c2.passed()) return c2;
        Check c3 = distinctSeeds(drbg);
        if (!c3.passed()) return c3;
        Check c4 = longRunLimit(sample);
        if (!c4.passed()) return c4;
        return new Check("RNG 健康检查(综合)", true, "");
    }

    /**
     * 块级去重 + 差分多样性联合检测。
     * 单纯块去重对“周期 >= 样本长度”的计数器失效（窗口内不重复），因此追加
     * 相邻字节差分检测：真实随机源的差分应覆盖大部分取值，而线性计数器/常量源
     * 的差分只有 1 个取值。阈值取 64（256 个可能值的 1/4），经验上对正常
     * DRBG 极宽松、对结构化伪随机极敏感。
     */
    public static Check noRepeatedBlocks(byte[] sample) {
        int blockLen = 8;
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (int i = 0; i + blockLen <= sample.length; i += blockLen) {
            String block = Hex.encode(Arrays.copyOfRange(sample, i, i + blockLen));
            if (!seen.add(block)) {
                return new Check("RNG 块去重", false, "出现重复 8 字节块: " + block);
            }
        }
        boolean[] diffSeen = new boolean[256];
        for (int i = 1; i < sample.length; i++) {
            int diff = (sample[i] - sample[i - 1]) & 0xff;
            diffSeen[diff] = true;
        }
        int distinct = 0;
        for (boolean b : diffSeen) {
            if (b) distinct++;
        }
        if (distinct < 64) {
            return new Check("RNG 差分多样性", false,
                    "相邻字节差分仅 " + distinct + " 种取值，疑似线性/常量伪随机");
        }
        return new Check("RNG 块去重/差分", true, "diffKinds=" + distinct);
    }

    /**
     * 字节频率卡方检测（255 自由度）。阈值取宽松区间 [100, 800]：
     * 正常 DRBG 输出落在区间中部；常量/偏置严重的伪随机会显著越界。
     */
    public static Check byteFrequency(byte[] sample) {
        if (sample.length < 256) {
            return new Check("RNG 字节频率", false, "样本不足 256 字节");
        }
        long[] freq = new long[256];
        for (byte b : sample) {
            freq[b & 0xff]++;
        }
        double expected = sample.length / 256.0;
        double chi = 0;
        for (long f : freq) {
            double d = f - expected;
            chi += d * d / expected;
        }
        if (chi < 100.0 || chi > 800.0) {
            return new Check("RNG 字节频率", false,
                    "卡方统计量越界: " + String.format(java.util.Locale.ROOT, "%.2f", chi));
        }
        return new Check("RNG 字节频率", true,
                "chi2=" + String.format(java.util.Locale.ROOT, "%.1f", chi));
    }

    /**
     * 种子独立性：两次 generateSeed 必须不同、非全零，且不允许呈逐字节递增
     * （计数器型伪随机的典型特征）。
     */
    public static Check distinctSeeds(SecureRandom sr) {
        byte[] a = sr.generateSeed(32);
        byte[] b = sr.generateSeed(32);
        if (java.security.MessageDigest.isEqual(a, b)) {
            return new Check("RNG 种子独立性", false, "两次 generateSeed 输出相同");
        }
        boolean allZero = true;
        for (byte x : a) {
            if (x != 0) { allZero = false; break; }
        }
        if (allZero) {
            return new Check("RNG 种子独立性", false, "generateSeed 返回全零");
        }
        boolean monotonic = true;
        for (int i = 1; i < b.length; i++) {
            if ((b[i] & 0xff) != ((b[i - 1] & 0xff) + 1) % 256) {
                monotonic = false;
                break;
            }
        }
        if (monotonic) {
            return new Check("RNG 种子独立性", false, "种子呈逐字节递增，疑似计数器型伪随机");
        }
        return new Check("RNG 种子独立性", true, "");
    }

    /** 游程检测：不允许出现超过 24 个相同比特的长游程（退化 RNG 典型特征）。 */
    public static Check longRunLimit(byte[] sample) {
        int maxRun = 0;
        int run = 0;
        int prev = -1;
        for (byte b : sample) {
            for (int bit = 7; bit >= 0; bit--) {
                int v = (b >>> bit) & 1;
                if (v == prev) {
                    run++;
                    maxRun = Math.max(maxRun, run);
                } else {
                    run = 1;
                    prev = v;
                }
            }
        }
        if (maxRun > 24) {
            return new Check("RNG 游程检测", false, "最长相同比特游程 " + maxRun + " 超过 24");
        }
        return new Check("RNG 游程检测", true, "maxRun=" + maxRun);
    }
}
