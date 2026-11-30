package com.taxguard;

/**
 * 加固框架的运行配置。默认值即为推荐的安全配置，可用系统属性覆盖以便灰度。
 *
 * 系统属性（均带 taxguard. 前缀）：
 *   taxguard.failClosed        true(默认)/false  失守后是否拒绝一切网关密码调用
 *   taxguard.watchdogMs        看门狗轮询毫秒，默认 5000；<=0 表示不启动后台线程
 *   taxguard.reorderProviders  true/false(默认)  启动时是否把可信提供者前置（默认不动厂商库的顺序）
 *   taxguard.rngDrbgStrength   DRBG 安全强度，默认 256
 *   taxguard.rngSampleSize     RNG 健康检查样本字节数，默认 256
 */
public final class GuardConfig {

    private final boolean failClosed;
    private final long watchdogMs;
    private final boolean reorderProviders;
    private final int drbgStrength;
    private final int rngSampleSize;

    private GuardConfig(boolean failClosed, long watchdogMs, boolean reorderProviders,
                        int drbgStrength, int rngSampleSize) {
        this.failClosed = failClosed;
        this.watchdogMs = watchdogMs;
        this.reorderProviders = reorderProviders;
        this.drbgStrength = drbgStrength;
        this.rngSampleSize = rngSampleSize;
    }

    public static GuardConfig fromSystemProperties() {
        return new GuardConfig(
                Boolean.parseBoolean(System.getProperty("taxguard.failClosed", "true")),
                Long.parseLong(System.getProperty("taxguard.watchdogMs", "5000")),
                Boolean.parseBoolean(System.getProperty("taxguard.reorderProviders", "false")),
                Integer.parseInt(System.getProperty("taxguard.rngDrbgStrength", "256")),
                Integer.parseInt(System.getProperty("taxguard.rngSampleSize", "256")));
    }

    public boolean isFailClosed()       { return failClosed; }
    public long getWatchdogMs()         { return watchdogMs; }
    public boolean isReorderProviders() { return reorderProviders; }
    public int getDrbgStrength()        { return drbgStrength; }
    public int getRngSampleSize()       { return rngSampleSize; }

    @Override
    public String toString() {
        return "GuardConfig{failClosed=" + failClosed
                + ", watchdogMs=" + watchdogMs
                + ", reorderProviders=" + reorderProviders
                + ", drbgStrength=" + drbgStrength
                + ", rngSampleSize=" + rngSampleSize + '}';
    }
}
