import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * KAT 向量一次性生成器（仅在构建期由安全负责人执行，不进入运行时 classpath）。
 *
 * 运行：
 *   javac -d build/tools tools/GenerateVectors.java
 *   java -cp build/tools GenerateVectors
 *
 * 输出可直接粘贴回 KnownAnswerTests 的字段。摘要/HMAC 向量同时与
 * NIST FIPS 180-4、RFC 4231 公开值交叉核对（输出里附标准值对照）。
 */
public final class GenerateVectors {

    private static final Base64.Encoder B64 = Base64.getEncoder();
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    public static void main(String[] args) throws Exception {
        line("摘要（对照 FIPS 180-4 标准值）");
        digestVector("SHA-256", new byte[0],
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        digestVector("SHA-256", "abc".getBytes(StandardCharsets.US_ASCII),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        digestVector("SHA-384", "abc".getBytes(StandardCharsets.US_ASCII),
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
                        + "8086072ba1e7cc2358baeca134c825a7");
        digestVector("SHA-512", "abc".getBytes(StandardCharsets.US_ASCII),
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                        + "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");

        line("HMAC-SHA256（对照 RFC 4231 用例 1：key=20 字节 0x0b）");
        byte[] hmacKey = new byte[20];
        java.util.Arrays.fill(hmacKey, (byte) 0x0b);
        byte[] hmacMsg = "Hi There".getBytes(StandardCharsets.US_ASCII);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(hmacKey, "HmacSHA256"));
        String hmacOut = hex(mac.doFinal(hmacMsg));
        System.out.println("HMAC_SHA256_EXPECTED = \"" + hmacOut + "\";");
        System.out.println("  标准值 b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
                + " 匹配=" + hmacOut.equals(
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));

        line("RSA-2048 固定密钥对与 PKCS#1 v1.5 签名向量");
        KeyPairGenerator rsaKpg = KeyPairGenerator.getInstance("RSA");
        rsaKpg.initialize(2048, new FixedRandom());
        KeyPair rsa = rsaKpg.generateKeyPair();
        emitKeyPair("RSA", rsa);
        byte[] rsaMsg = "tax-invoice-rsa-kat-0001".getBytes(StandardCharsets.UTF_8);
        Signature rsaSig = Signature.getInstance("SHA256withRSA");
        rsaSig.initSign(rsa.getPrivate());
        rsaSig.update(rsaMsg);
        System.out.println("RSA_PKCS1_SIG_HEX = \"" + hex(rsaSig.sign()) + "\";");

        line("EC P-256 固定密钥对与 ECDSA 签名向量（用固定种子 SHA1PRNG 固定签名随机数 k）");
        KeyPairGenerator ecKpg = KeyPairGenerator.getInstance("EC");
        ecKpg.initialize(256, new FixedRandom());
        KeyPair ec = ecKpg.generateKeyPair();
        emitKeyPair("EC", ec);
        byte[] ecMsg = "tax-invoice-ecdsa-kat-0001".getBytes(StandardCharsets.UTF_8);
        byte[] ecRngSeed = "ECDSA-KAT-FIXED-SEED-0001-32BYTES"
                .getBytes(StandardCharsets.US_ASCII);
        Signature ecSig = Signature.getInstance("SHA256withECDSA");
        ecSig.initSign(ec.getPrivate(), seededSha1(ecRngSeed));
        ecSig.update(ecMsg);
        byte[] s1 = ecSig.sign();
        Signature ecSig2 = Signature.getInstance("SHA256withECDSA");
        ecSig2.initSign(ec.getPrivate(), seededSha1(ecRngSeed));
        ecSig2.update(ecMsg);
        byte[] s2 = ecSig2.sign();
        System.out.println("ECDSA_SIG_DER_HEX = \"" + hex(s1) + "\";");
        System.out.println("  两次签名确定性: " + java.security.MessageDigest.isEqual(s1, s2));
        Signature ecVer = Signature.getInstance("SHA256withECDSA");
        ecVer.initVerify(ec.getPublic());
        ecVer.update(ecMsg);
        System.out.println("  固定签名公钥验签: " + ecVer.verify(s1));

        line("Ed25519 固定密钥对与签名向量（RFC 8032 确定性签名）");
        KeyPairGenerator edKpg = KeyPairGenerator.getInstance("Ed25519");
        edKpg.initialize(java.security.spec.NamedParameterSpec.ED25519, new FixedRandom());
        KeyPair ed = edKpg.generateKeyPair();
        emitKeyPair("ED", ed);
        byte[] edMsg = "tax-invoice-ed25519-kat-0001".getBytes(StandardCharsets.UTF_8);
        Signature edSig = Signature.getInstance("Ed25519");
        edSig.initSign(ed.getPrivate());
        edSig.update(edMsg);
        System.out.println("ED25519_SIG_HEX = \"" + hex(edSig.sign()) + "\";");

        line("AES-256-GCM 固定向量（key/iv 固定 -> ct+tag 固化）");
        KeyGenerator aesKpg = KeyGenerator.getInstance("AES");
        aesKpg.init(256, new FixedRandom());
        SecretKey aesKey = aesKpg.generateKey();
        byte[] iv = new byte[12];
        new FixedRandom().nextBytes(iv);
        byte[] plain = "invoice-number-2026-0001".getBytes(StandardCharsets.UTF_8);
        byte[] aad = "invoice-aad".getBytes(StandardCharsets.UTF_8);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(128, iv));
        cipher.updateAAD(aad);
        byte[] ctAndTag = cipher.doFinal(plain);
        System.out.println("AES_KEY_HEX = \"" + hex(aesKey.getEncoded()) + "\";");
        System.out.println("AES_IV_HEX  = \"" + hex(iv) + "\";");
        System.out.println("AES_CT_AND_TAG_HEX = \"" + hex(ctAndTag) + "\";");

        line("SHA1PRNG 确定性向量（32 字节全 0 种子 -> 32 字节输出）");
        SecureRandom sha1 = SecureRandom.getInstance("SHA1PRNG");
        sha1.setSeed(new byte[32]);
        byte[] rngOut = new byte[32];
        sha1.nextBytes(rngOut);
        System.out.println("SHA1PRNG_OUT_HEX = \"" + hex(rngOut) + "\";");

        line("完成：将以上字段回填到 KnownAnswerTests.java 后重新编译并运行 KAT");
    }

    private static void digestVector(String alg, byte[] msg, String standard) throws Exception {
        MessageDigest md = MessageDigest.getInstance(alg);
        String actual = hex(md.digest(msg));
        System.out.println(alg.replace("-", "") + " = \"" + actual + "\";  标准匹配="
                + actual.equals(standard));
    }

    private static void emitKeyPair(String tag, KeyPair kp) throws Exception {
        KeyFactory kf = KeyFactory.getInstance(
                tag.equals("ED") ? "Ed25519" : tag);
        // 重新编码确认 KeySpec 往返一致
        PrivateKey priv = kf.generatePrivate(
                new PKCS8EncodedKeySpec(kp.getPrivate().getEncoded()));
        PublicKey pub = kf.generatePublic(
                new X509EncodedKeySpec(kp.getPublic().getEncoded()));
        System.out.println(tag + "_PRIV_B64 = \""
                + B64.encodeToString(priv.getEncoded()) + "\";");
        System.out.println(tag + "_PUB_B64  = \""
                + B64.encodeToString(pub.getEncoded()) + "\";");
    }

    /** 固定种子 SHA1PRNG：SUN 的该 SPI 在显式 setSeed 后输出确定，用于固定 ECDSA 的 k。 */
    private static SecureRandom seededSha1(byte[] seed) throws Exception {
        SecureRandom sr = SecureRandom.getInstance("SHA1PRNG");
        sr.setSeed(seed);
        return sr;
    }

    /** 可复现的固定随机源，仅用于构建期生成固定密钥物料，绝不进入生产代码。 */
    private static final class FixedRandom extends SecureRandom {
        private long state = 0x5eed_0000_1234_5678L;

        @Override
        public void nextBytes(byte[] bytes) {
            for (int i = 0; i < bytes.length; i++) {
                state ^= (state << 13);
                state ^= (state >>> 7);
                state ^= (state << 17);
                bytes[i] = (byte) (state & 0xff);
            }
        }

        @Override
        public byte[] generateSeed(int numBytes) {
            byte[] b = new byte[numBytes];
            nextBytes(b);
            return b;
        }
    }

    private static String hex(byte[] data) {
        char[] out = new char[data.length * 2];
        for (int i = 0; i < data.length; i++) {
            int v = data[i] & 0xff;
            out[i * 2] = HEX[v >>> 4];
            out[i * 2 + 1] = HEX[v & 0x0f];
        }
        return new String(out);
    }

    private static void line(String s) {
        System.out.println();
        System.out.println("---- " + s + " ----");
    }
}
