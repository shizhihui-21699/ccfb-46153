package com.taxguard.demo;

import java.security.MessageDigest;
import java.security.Provider;
import java.security.SecureRandom;

/**
 * 模拟厂商开票 SDK。
 *
 * 关键约定：加固框架对它“零干涉”——不修改、不拦截、不重排它依赖的提供者。
 * 它内部继续使用 JCA 单参数 getInstance（跟随提供者顺序），
 * 在被 EVILTAX 插队后确实会落到厂商实现上，这正是其既有行为；
 * 框架只保证【我们自己的关键运算】不经由这条不可信路径。
 */
public final class VendorInvoiceSdk {

    private VendorInvoiceSdk() {}

    /** 开票动作：生成发票防伪摘要（演示厂商库自己的调用链）。 */
    public static String issueInvoice(String invoiceNumber) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256"); // 单参数，跟随顺序
        Provider serving = md.getProvider();
        byte[] digest = md.digest(invoiceNumber.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        System.out.printf("  [厂商SDK] 开票 %s -> 摘要由提供者 %s 提供%n",
                invoiceNumber, serving.getName());
        return toHex(digest);
    }

    /** 厂商库内部取随机数（演示其可预测实现仍在正常工作，框架未破坏开票功能）。 */
    public static byte[] vendorRandom(int n) throws Exception {
        SecureRandom sr = SecureRandom.getInstance("EvilRNG", EvilVendorProvider.NAME);
        byte[] buf = new byte[n];
        sr.nextBytes(buf);
        return buf;
    }

    private static String toHex(byte[] data) {
        StringBuilder sb = new StringBuilder();
        for (byte b : data) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
