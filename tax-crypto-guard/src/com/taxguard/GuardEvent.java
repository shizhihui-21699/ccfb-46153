package com.taxguard;

import java.time.Instant;

/**
 * 一次完整性检查中发现的事件。
 *
 * severity 语义：
 *  - CRITICAL：可信提供者本身被增/删/替换，或 KAT/RNG 健康检查失败 —— 直接触发 fail-closed；
 *  - WARNING ：仅不可信提供者发生增删（攻击侦察动作）—— 记录告警，不阻断业务。
 */
public final class GuardEvent {

    public enum Severity { CRITICAL, WARNING }

    private final Instant time;
    private final Severity severity;
    private final String code;
    private final String detail;

    public GuardEvent(Severity severity, String code, String detail) {
        this.time = Instant.now();
        this.severity = severity;
        this.code = code;
        this.detail = detail;
    }

    public Instant time()        { return time; }
    public Severity severity()   { return severity; }
    public String code()         { return code; }
    public String detail()       { return detail; }

    @Override
    public String toString() {
        return "[" + time + "] " + severity + " " + code + " - " + detail;
    }
}
