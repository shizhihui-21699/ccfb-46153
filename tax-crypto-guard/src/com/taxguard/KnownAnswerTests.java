package com.taxguard;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.List;

/**
 * 已知答案自检（Known-Answer Tests）。
 *
 * 用途：
 *  - 启动时对每个 (算法, 可信提供者) 组合验证输出与硬编码标准答案逐字节一致；
 *  - 运行期看门狗以较低频率复跑轻量子集，捕获“对象没换、输出被污染”的隐蔽替换。
 *
 * 向量来源（见 tools/GenerateVectors.java 的输出与 README 说明）：
 *  - 摘要/HMAC：NIST FIPS 180-4、RFC 4231 公开标准向量，可独立复核；
 *  - 签名/AES-GCM/SHA1PRNG：由 OpenJDK 21 的 java.base 内置实现一次性生成并固化，
 *    配合提供者身份锚点（java.base 模块）共同成立。
 */
public final class KnownAnswerTests {

    private KnownAnswerTests() {}

    /** 单条自检结果。 */
    public record Result(String name, boolean passed, String detail) {
        @Override
        public String toString() {
            return (passed ? "PASS " : "FAIL ") + name + (passed ? "" : " -> " + detail);
        }
    }

    // ------------------------------------------------------------------
    // 固化的测试向量（由 tools/GenerateVectors 生成并回填）
    // ------------------------------------------------------------------

    static final byte[] MSG_EMPTY = new byte[0];
    static final byte[] MSG_ABC   = "abc".getBytes(java.nio.charset.StandardCharsets.US_ASCII);

    // FIPS 180-4 标准摘要向量
    static final String SHA256_EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    static final String SHA256_ABC   = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    static final String SHA384_ABC   = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7";
    static final String SHA512_ABC   = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";

    // RFC 4231 用例 1：key=20 字节 0x0b，data="Hi There"
    static final byte[] HMAC_KEY = new byte[20];
    static final byte[] HMAC_MSG = "Hi There".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    static final String HMAC_SHA256_EXPECTED =
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";

    static {
        java.util.Arrays.fill(HMAC_KEY, (byte) 0x0b);
    }

    // RSA-2048 固定密钥对（PKCS#8 / X.509，DER 的 Base64）
    static final String RSA_PRIV_B64 = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCrmdcAGvx+ttCtrwglUy5x+sOZ2Kh6kXTYsWMyjaVQpy9T0vPtW4kQrwf4aoAA9/VSmoqwoKJqRoHqf0hmNEZtRHYJyyb0cy/SvjPMhL3Y0xYUXrKx9cdjn6QJWKQV46Q6uPUJeAZmGgyhBoXZLtNIK2fr6eshxnG+nzAsA/UNKpqao6/iDJGGiW9XYI8LkEO6ou7VNpdu95rt5WXZVvYa2iRSDfg8xpEqoAY+biAWhFKTf4RWAwO3KZxHoE36OiuhpXOII+KvFDQeilKOuY5sZHiPRYLmcjnt19Xh8/NW6V/28cY+2g82fQe44jPVA01gjGUEqAPNfbp+MvdmOeBfAgMBAAECggEAAPBN/0emgvDwEksnUcDzO5diE4jeXxFFoNvTjZa9xUOs3BoG0JEUHl2+vuqiOZ8hneqPgKjYSpmJI2W/2SNHEVjzBlmwpFyu8cmtkdxWB4YcFE9yTcvo49AfPxfXifEdWF7jpEIeUteoowbcm5QIftgR8PXuHdiujZrkUhFReVl0hPa8FYdBnYkn0AEWR11EAkgfdkM0HXP3qzFHvh6Ptav1SSaQMr5GJVqJXcI9DS0vodR1CJWnosrrr2a3rSFKmiWfkkxJ9dt75e2aaZtWcNipyGEO8CLnFQ4SXd80ZLa4d9F8BWUiJCPxrFyPz4CLUVWQybGRz9Rb+6oclrhy9QKBgQDUlXSUhXYEZjrCF4ccwFXRdN6FxJ+GqXwSmL9oUsIHj9gJvbhbO01fCV0nO/EwPF48AMwvXc1MRmBokOVGcLCfcowN24wzXfVkFGKayU5YwJm4k2ZgVpJZ3wg+Il76Bz3fSpyFfm6EVYPEIS8Li+bp1tnAc0VBhaYVxcw5JxNv5QKBgQDOpawJrcA5AzGB7t9QaNTHkm/5ZGCGe99q8NsOvEc37W6s47Sx2jfvoPPOu1yU3egZawFDzTrqLZ8WNNYb/2J2zi3zHpbJRs5Lo67LQjSMTRnr3rUibEiwmfKjki+9vkWdkN/mgXhexFlxE20N0ZrpKKpX+b6D3r/a+VDIXR1i8wKBgQCQvcoIre4zBKARMw/Npa9I0/gGwF+VwqQ1zUbV8zMlDu2bhE+X3oLJqIiChC+uFgxbcneT8JwtyOUvjShuk5/OkKGHdeq5tsm0AKU6msH7b/e6UrIr+gXfpxnnpGNifbfE5vo3cmQxOkBjM+ziQblRkfXlMRcAi80PmgN5DoAPeQKBgDa7bpuJp5XyIJS3ffJAMctCH+JAEcjM2lnqvTpj58EKY/vqu5s3nwUa7jhdK6JKPAUvcEBTBT2tI6uwBt2XgK7S4Ry5h1p8JHuoOM2hFWXrrefpLrSVVZNg0wE74OUyliGrk4Hr3MPM4Zuvd3znfU4v9R4kCa/Huaz3x8upzfS9AoGAeGZQZfhvAIZVRAIIUQS+wN8Z9npVdT/rT1WJR3Et51tbBkhWQAgDZ1VE9aqtglH9XWsLgw41DZCh/kDdEIJhHDPQPEnu8jgIorMPb2L4A/mEZrU98epiWp3YyHwcoNEdjwGNz98lw3t/PpV4PcAnsynzGGPXN344Cw6nPCa1BEY=";
    static final String RSA_PUB_B64  = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAq5nXABr8frbQra8IJVMucfrDmdioepF02LFjMo2lUKcvU9Lz7VuJEK8H+GqAAPf1UpqKsKCiakaB6n9IZjRGbUR2Ccsm9HMv0r4zzIS92NMWFF6ysfXHY5+kCVikFeOkOrj1CXgGZhoMoQaF2S7TSCtn6+nrIcZxvp8wLAP1DSqamqOv4gyRholvV2CPC5BDuqLu1TaXbvea7eVl2Vb2GtokUg34PMaRKqAGPm4gFoRSk3+EVgMDtymcR6BN+joroaVziCPirxQ0HopSjrmObGR4j0WC5nI57dfV4fPzVulf9vHGPtoPNn0HuOIz1QNNYIxlBKgDzX26fjL3ZjngXwIDAQAB";
    static final byte[] RSA_KAT_MSG  = "tax-invoice-rsa-kat-0001".getBytes(java.nio.charset.StandardCharsets.UTF_8);
    static final String RSA_PKCS1_SIG_HEX = "2a0bc1ec4b43d73f72ce0c2c8f9fcdc654a9b42fa69f73aa69f4af525a87e5a65f4fdf1065409409b532fd3662052a38ba34063431e9316dd9a333cb01c734201e89a0df59091131bbf8913edc5fb7b7acb293682099e2811810f8236834e75520030263dcd05e3d8b8bf2097fa5470e63b9ad453b40968a214559ed25ec2e0fd81cb21208530e9f84ddb7e82c70c78af620ebd75a6de2c8c8ab505dacadae8a1afca6356a9eab34ae7ed0004f3eb12effffef3c823c031f409dfe6dd7c841c90d5d21a10e669e3c8fb955df485e8d9a73b1544cf3c7fe26125c7640f7861b62710c9b08c2c89c79cf47c9da94993a9d0216ad4284c6f1b37079e9dc0beedd4e";

    // EC P-256 固定密钥对
    static final String EC_PRIV_B64 = "MEECAQAwEwYHKoZIzj0CAQYIKoZIzj0DAQcEJzAlAgEBBCBHxMwqULVS3pWkDa7UzcY5m/Jr8M+4RlrHwX1oihgsYA==";
    static final String EC_PUB_B64  = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEczxYSiyeU7kopw1n+WO0oll2daUhAZfKJ3rLVHHIEzBodTiFAkbUMs7gPZrKOYzaCg5/FjaWRIv8+Em9VpsG7Q==";
    static final byte[] EC_KAT_MSG  = "tax-invoice-ecdsa-kat-0001".getBytes(java.nio.charset.StandardCharsets.UTF_8);
    static final byte[] EC_RNG_SEED = "ECDSA-KAT-FIXED-SEED-0001-32BYTES"
            .getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    static final String ECDSA_SIG_DER_HEX = "304402201ae2e23f8a82ebf3529ed646924159397f8a230f64cd5b7491802323bf9aa02b022074906280377e45b23fccc2055db85cbe8294bc86f49233d13242305f0cb33b99";

    // Ed25519 固定密钥对（RFC 8032 签名确定性）
    static final String ED_PRIV_B64 = "MC4CAQAwBQYDK2VwBCIEINSVdJSFdgRmOsIXhxzAVdF03oXEn4apfBKYv2hSwgeP";
    static final String ED_PUB_B64  = "MCowBQYDK2VwAyEAYDaLL+DJAgeUEBis7tIy42FfFai4n5Vq1c5/Ya+1cKo=";
    static final byte[] ED_KAT_MSG  = "tax-invoice-ed25519-kat-0001".getBytes(java.nio.charset.StandardCharsets.UTF_8);
    static final String ED25519_SIG_HEX = "e3aac3855e2e5f66b86bcce287038c83ae4b942c08e7d49668163ef9a81e2325862224088b69b6b4bbdff3477c3e58ae63af54a21242a0fa6d3ee614d62bd302";

    // AES-256-GCM 固定向量（SunJCE 生成后固化）
    static final String AES_KEY_HEX    = "d4957494857604663ac217871cc055d174de85c49f86a97c1298bf6852c2078f";
    static final String AES_IV_HEX     = "d4957494857604663ac21787";
    static final byte[] AES_PLAIN      = "invoice-number-2026-0001".getBytes(java.nio.charset.StandardCharsets.UTF_8);
    static final byte[] AES_AAD        = "invoice-aad".getBytes(java.nio.charset.StandardCharsets.UTF_8);
    static final String AES_CT_AND_TAG_HEX = "78c8aad5c4e73f4a9a7f4b67f4ac9f2dac0427013d65cc4eb924c992e93ea7db82e61b1975932c0b";

    // SHA1PRNG 确定性向量（固定 32 字节种子 -> 固定输出；该 SPI 属 SUN/java.base）
    static final byte[] SHA1PRNG_SEED = new byte[32]; // 全 0 种子
    static final String SHA1PRNG_OUT_HEX = "fe0d0f003967c2c1ce411b9a76f5b7abd0cd38b11b8a78506ee3cc136274bc9f";

    // ------------------------------------------------------------------
    // 全量自检（启动时执行）
    // ------------------------------------------------------------------

    public static List<Result> runAll(TrustedProviders tp) {
        List<Result> results = new ArrayList<>();
        results.add(digest(tp, "SHA-256", MSG_EMPTY, SHA256_EMPTY));
        results.add(digest(tp, "SHA-256", MSG_ABC, SHA256_ABC));
        results.add(digest(tp, "SHA-384", MSG_ABC, SHA384_ABC));
        results.add(digest(tp, "SHA-512", MSG_ABC, SHA512_ABC));
        results.add(hmacSha256(tp));
        results.add(rsaPkcs1(tp));
        results.add(ecdsa(tp));
        results.add(ed25519(tp));
        results.add(aesGcm(tp));
        results.add(sha1PrngDeterministic(tp));
        return results;
    }

    /** 轻量子集（运行期看门狗复跑）：摘要 + HMAC + 确定性 RNG，毫秒级完成。 */
    public static List<Result> runQuickSubset(TrustedProviders tp) {
        List<Result> results = new ArrayList<>();
        results.add(digest(tp, "SHA-256", MSG_ABC, SHA256_ABC));
        results.add(hmacSha256(tp));
        results.add(sha1PrngDeterministic(tp));
        return results;
    }

    public static void assertAllPassed(List<Result> results) throws GuardException {
        List<Result> failed = results.stream().filter(r -> !r.passed()).toList();
        if (!failed.isEmpty()) {
            throw new GuardException("KAT 自检失败，可信实现疑似被替换: " + failed);
        }
    }

    // ------------------------------------------------------------------
    // 各算法的具体用例
    // ------------------------------------------------------------------

    private static Result digest(TrustedProviders tp, String alg, byte[] input, String expectedHex) {
        // 篡改演练钩子：仅对 SHA-256("abc") 生效，模拟实现输出与固化向量偏离
        String expected = ("SHA-256".equals(alg) && input.length == 3 && tamperedSha256Abc != null)
                ? tamperedSha256Abc : expectedHex;
        try {
            java.security.MessageDigest md =
                    java.security.MessageDigest.getInstance(alg,
                            tp.require(TrustedProviders.Engine.MESSAGE_DIGEST, alg));
            String actual = Hex.encode(md.digest(input));
            return check(alg + " KAT", actual, expected);
        } catch (Exception e) {
            return new Result(alg + " KAT", false, e.toString());
        }
    }

    private static Result hmacSha256(TrustedProviders tp) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256",
                    tp.require(TrustedProviders.Engine.MAC, "HmacSHA256"));
            mac.init(new SecretKeySpec(HMAC_KEY, "HmacSHA256"));
            String actual = Hex.encode(mac.doFinal(HMAC_MSG));
            return check("HmacSHA256 KAT", actual, HMAC_SHA256_EXPECTED);
        } catch (Exception e) {
            return new Result("HmacSHA256 KAT", false, e.toString());
        }
    }

    private static Result rsaPkcs1(TrustedProviders tp) {
        try {
            KeyFactory kf = KeyFactory.getInstance("RSA",
                    tp.require(TrustedProviders.Engine.KEY_FACTORY, "RSA"));
            PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(base64(RSA_PRIV_B64)));
            PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(base64(RSA_PUB_B64)));

            Signature signer = Signature.getInstance("SHA256withRSA",
                    tp.require(TrustedProviders.Engine.SIGNATURE, "SHA256withRSA"));
            signer.initSign(priv);
            signer.update(RSA_KAT_MSG);
            String actualSig = Hex.encode(signer.sign());
            Result kat = check("SHA256withRSA KAT(签名确定性)", actualSig, RSA_PKCS1_SIG_HEX);
            if (!kat.passed()) {
                return kat;
            }

            // 同时验证验签链路：标准答案必须能被可信实现验证通过
            Signature verifier = Signature.getInstance("SHA256withRSA",
                    tp.require(TrustedProviders.Engine.SIGNATURE, "SHA256withRSA"));
            verifier.initVerify(pub);
            verifier.update(RSA_KAT_MSG);
            boolean ok = verifier.verify(Hex.decode(RSA_PKCS1_SIG_HEX));
            return new Result("SHA256withRSA KAT(验签链路)", ok,
                    ok ? "" : "固化签名未通过可信实现验签");
        } catch (Exception e) {
            return new Result("SHA256withRSA KAT", false, e.toString());
        }
    }

    private static Result ecdsa(TrustedProviders tp) {
        try {
            KeyFactory kf = KeyFactory.getInstance("EC",
                    tp.require(TrustedProviders.Engine.KEY_FACTORY, "EC"));
            PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(base64(EC_PRIV_B64)));
            PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(base64(EC_PUB_B64)));

            // ECDSA 是随机化签名（RFC 6979 非默认）。KAT 用固定种子的可信 SHA1PRNG
            // 作为 initSign 的随机源把 k 固定，从而得到可复现的标准答案；
            // 同时这也覆盖了“签名随机数来源”这条链路。
            java.security.SecureRandom fixedK =
                    java.security.SecureRandom.getInstance("SHA1PRNG",
                            tp.require(TrustedProviders.Engine.SECURE_RANDOM, "SHA1PRNG"));
            fixedK.setSeed(EC_RNG_SEED);

            Signature s1 = Signature.getInstance("SHA256withECDSA",
                    tp.require(TrustedProviders.Engine.SIGNATURE, "SHA256withECDSA"));
            s1.initSign(priv, fixedK);
            s1.update(EC_KAT_MSG);
            byte[] sig1 = s1.sign();

            java.security.SecureRandom fixedK2 =
                    java.security.SecureRandom.getInstance("SHA1PRNG",
                            tp.require(TrustedProviders.Engine.SECURE_RANDOM, "SHA1PRNG"));
            fixedK2.setSeed(EC_RNG_SEED);
            Signature s2 = Signature.getInstance("SHA256withECDSA",
                    tp.require(TrustedProviders.Engine.SIGNATURE, "SHA256withECDSA"));
            s2.initSign(priv, fixedK2);
            s2.update(EC_KAT_MSG);
            byte[] sig2 = s2.sign();

            if (!java.security.MessageDigest.isEqual(sig1, sig2)) {
                return new Result("SHA256withECDSA KAT(确定性)", false,
                        "两次签名不一致，随机数源疑似异常");
            }
            Result kat = check("SHA256withECDSA KAT(固化向量)",
                    Hex.encode(sig1), ECDSA_SIG_DER_HEX);
            if (!kat.passed()) {
                return kat;
            }

            Signature verifier = Signature.getInstance("SHA256withECDSA",
                    tp.require(TrustedProviders.Engine.SIGNATURE, "SHA256withECDSA"));
            verifier.initVerify(pub);
            verifier.update(EC_KAT_MSG);
            boolean ok = verifier.verify(Hex.decode(ECDSA_SIG_DER_HEX));
            return new Result("SHA256withECDSA KAT(验签链路)", ok,
                    ok ? "" : "固化签名未通过可信实现验签");
        } catch (Exception e) {
            return new Result("SHA256withECDSA KAT", false, e.toString());
        }
    }

    private static Result ed25519(TrustedProviders tp) {
        try {
            KeyFactory kf = KeyFactory.getInstance("Ed25519",
                    tp.require(TrustedProviders.Engine.KEY_FACTORY, "Ed25519"));
            PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(base64(ED_PRIV_B64)));
            PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(base64(ED_PUB_B64)));

            Signature signer = Signature.getInstance("Ed25519",
                    tp.require(TrustedProviders.Engine.SIGNATURE, "Ed25519"));
            signer.initSign(priv);
            signer.update(ED_KAT_MSG);
            String actual = Hex.encode(signer.sign());
            Result kat = check("Ed25519 KAT(签名确定性)", actual, ED25519_SIG_HEX);
            if (!kat.passed()) {
                return kat;
            }
            Signature verifier = Signature.getInstance("Ed25519",
                    tp.require(TrustedProviders.Engine.SIGNATURE, "Ed25519"));
            verifier.initVerify(pub);
            verifier.update(ED_KAT_MSG);
            boolean ok = verifier.verify(Hex.decode(ED25519_SIG_HEX));
            return new Result("Ed25519 KAT(验签链路)", ok,
                    ok ? "" : "固化签名未通过可信实现验签");
        } catch (Exception e) {
            return new Result("Ed25519 KAT", false, e.toString());
        }
    }

    private static Result aesGcm(TrustedProviders tp) {
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding",
                    tp.require(TrustedProviders.Engine.CIPHER, "AES/GCM/NoPadding"));
            SecretKeySpec key = new SecretKeySpec(Hex.decode(AES_KEY_HEX), "AES");
            GCMParameterSpec params = new GCMParameterSpec(128, Hex.decode(AES_IV_HEX));
            cipher.init(Cipher.ENCRYPT_MODE, key, params);
            cipher.updateAAD(AES_AAD);
            byte[] ctAndTag = cipher.doFinal(AES_PLAIN);
            Result kat = check("AES-256-GCM KAT(加密)",
                    Hex.encode(ctAndTag), AES_CT_AND_TAG_HEX);
            if (!kat.passed()) {
                return kat;
            }

            // 反向解密验证，覆盖 Cipher 两个方向的服务实现
            Cipher dec = Cipher.getInstance("AES/GCM/NoPadding",
                    tp.require(TrustedProviders.Engine.CIPHER, "AES/GCM/NoPadding"));
            dec.init(Cipher.DECRYPT_MODE, key,
                    new GCMParameterSpec(128, Hex.decode(AES_IV_HEX)));
            dec.updateAAD(AES_AAD);
            byte[] plain = dec.doFinal(Hex.decode(AES_CT_AND_TAG_HEX));
            boolean ok = java.security.MessageDigest.isEqual(plain, AES_PLAIN);
            return new Result("AES-256-GCM KAT(解密往返)", ok,
                    ok ? "" : "解密结果与明文不符");
        } catch (Exception e) {
            return new Result("AES-256-GCM KAT", false, e.toString());
        }
    }

    /**
     * SHA1PRNG 确定性 KAT：SUN 的 SHA1PRNG 在显式 setSeed 后输出完全确定。
     * 这是对“可预测随机数”威胁最直接的回归测试 —— 若该 SPI 被顶替，输出必然偏离固化向量。
     * 注意：生产随机数默认使用 DRBG，SHA1PRNG 仅用于自检。
     */
    private static Result sha1PrngDeterministic(TrustedProviders tp) {
        try {
            java.security.SecureRandom sr = java.security.SecureRandom.getInstance("SHA1PRNG",
                    tp.require(TrustedProviders.Engine.SECURE_RANDOM, "SHA1PRNG"));
            sr.setSeed(SHA1PRNG_SEED);
            byte[] out = new byte[32];
            sr.nextBytes(out);
            return check("SHA1PRNG 确定性 KAT", Hex.encode(out), SHA1PRNG_OUT_HEX);
        } catch (Exception e) {
            return new Result("SHA1PRNG 确定性 KAT", false, e.toString());
        }
    }

    // ------------------------------------------------------------------

    private static Result check(String name, String actualHex, String expectedHex) {
        if (actualHex.equalsIgnoreCase(expectedHex)) {
            return new Result(name, true, "");
        }
        return new Result(name, false,
                "期望 " + expectedHex + " 实际 " + actualHex);
    }

    private static byte[] base64(String b64) {
        return java.util.Base64.getDecoder().decode(b64);
    }

    /** 占位符保护：防止向量未回填时误判通过。 */
    public static boolean vectorsAreBaked() {
        return !SHA256_ABC.startsWith("VECTOR_") && !RSA_PUB_B64.startsWith("VECTOR_");
    }

    // ------------------------------------------------------------------
    // 篡改演练钩子（包内可见，仅允许同包测试/演练使用；生产代码无调用路径）
    //
    // 语义：用错误的标准答案模拟“可信 SPI 输出已被篡改”——真实篡改下实现给出的
    // 输出与固化向量不一致，与这里把基准改错在 KAT 判分逻辑上完全等价。
    // ------------------------------------------------------------------

    private static String tamperedSha256Abc = null;

    /** 演练专用：注入错误标准答案以模拟 SPI 输出污染。生产代码不得调用。 */
    public static void injectTamperedDigestVectorForDrill(String wrongExpectedHex) {
        tamperedSha256Abc = wrongExpectedHex;
    }

    /** 演练专用：清除注入。 */
    public static void resetDrillInjections() {
        tamperedSha256Abc = null;
    }
}
