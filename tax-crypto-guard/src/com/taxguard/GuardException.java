package com.taxguard;

/**
 * 可信密码网关的统一受检异常。
 *
 * 设计意图：网关任何一个环节（可信提供者解析失败、自检失败、看门狗已判定失守）
 * 都抛出该异常，调用方无法在不知情的情况下拿到被替换的实现，即 fail-closed。
 */
public class GuardException extends Exception {

    private static final long serialVersionUID = 1L;

    public GuardException(String message) {
        super(message);
    }

    public GuardException(String message, Throwable cause) {
        super(message, cause);
    }
}
