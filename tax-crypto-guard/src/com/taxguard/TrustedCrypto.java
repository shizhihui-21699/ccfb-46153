package com.taxguard;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.KeySpec;

/**
 * 业务代码进行关键密码运算的唯一入口。
 *
 * 不可绕过的三条规则：
 *   1) 每个方法都先过 Guard.requireOpen() 闸门，失守即抛 GuardException；
 *   2) 一律使用 getInstance(algorithm, 显式可信 Provider) 双参数重载，
 *      JCA 不进行任何基于提供者顺序的搜索，因此运行期提供者列表被任意增删重排，
 *      都无法改变本网关的实际实现归属；
 *   3) 算法集合是白名单，未在 TrustedProviders 路由表登记的算法一律拒绝。
 *
 * 关于“同一算法名在不同提供者下行为有差异”：
 *   算法名与提供者的绑定在路由表里一对一固定（例如 SHA256withRSA 永远走 SunRsaSign），
 *   再由 KAT 锁定该绑定下的输出，业务侧拿到的行为是确定且可回归的。
 */
public final class TrustedCrypto {

    private TrustedCrypto() {}

    // ---------------------------------------------------------------
    // 摘要
    // ---------------------------------------------------------------

    public static MessageDigest digest(String algorithm) throws GuardException {
        Guard g = Guard.get();
        g.requireOpen();
        try {
            return MessageDigest.getInstance(algorithm,
                    g.providers().require(TrustedProviders.Engine.MESSAGE_DIGEST, algorithm));
        } catch (GuardException e) {
            throw e;
        } catch (Exception e) {
            throw new GuardException("可信摘要实例化失败: " + algorithm, e);
        }
    }

    public static byte[] sha256(byte[] data) throws GuardException {
        return digest("SHA-256").digest(data);
    }

    public static byte[] sha384(byte[] data) throws GuardException {
        return digest("SHA-384").digest(data);
    }

    public static byte[] sha512(byte[] data) throws GuardException {
        return digest("SHA-512").digest(data);
    }

    // ---------------------------------------------------------------
    // 随机数：唯一可信来源，禁止业务代码直接 new SecureRandom()/getInstance(单参数)
    // ---------------------------------------------------------------

    public static SecureRandom rng() throws GuardException {
        Guard g = Guard.get();
        g.requireOpen();
        return g.drbg();
    }

    public static byte[] randomBytes(int n) throws GuardException {
        byte[] buf = new byte[n];
        rng().nextBytes(buf);
        return buf;
    }

    // ---------------------------------------------------------------
    // 签名 / 验签
    // ---------------------------------------------------------------

    public static Signature signature(String algorithm) throws GuardException {
        Guard g = Guard.get();
        g.requireOpen();
        try {
            return Signature.getInstance(algorithm,
                    g.providers().require(TrustedProviders.Engine.SIGNATURE, algorithm));
        } catch (GuardException e) {
            throw e;
        } catch (Exception e) {
            throw new GuardException("可信签名实例化失败: " + algorithm, e);
        }
    }

    /**
     * 带显式可信随机源的签名实例（PSS 等需要随机源的算法必须走这里）。
     * 即使 JCA 内部默认随机源被污染，签名使用的随机数仍来自可信 DRBG。
     */
    public static Signature signature(String algorithm, AlgorithmParameterSpec params)
            throws GuardException {
        Signature sig = signature(algorithm);
        try {
            sig.setParameter(params);
        } catch (Exception e) {
            throw new GuardException("签名参数设置失败: " + algorithm, e);
        }
        return sig;
    }

    public static byte[] sign(String algorithm, PrivateKey key, byte[] data) throws GuardException {
        try {
            Signature sig = signature(algorithm);
            sig.initSign(key, rng());
            sig.update(data);
            return sig.sign();
        } catch (GuardException e) {
            throw e;
        } catch (Exception e) {
            throw new GuardException("可信签名失败: " + algorithm, e);
        }
    }

    public static boolean verify(String algorithm, PublicKey key, byte[] data, byte[] sigBytes)
            throws GuardException {
        try {
            Signature sig = signature(algorithm);
            sig.initVerify(key);
            sig.update(data);
            return sig.verify(sigBytes);
        } catch (GuardException e) {
            throw e;
        } catch (Exception e) {
            throw new GuardException("可信验签失败: " + algorithm, e);
        }
    }

    // ---------------------------------------------------------------
    // 对称加密 / MAC
    // ---------------------------------------------------------------

    public static Cipher cipher(String transformation) throws GuardException {
        Guard g = Guard.get();
        g.requireOpen();
        try {
            return Cipher.getInstance(transformation,
                    g.providers().require(TrustedProviders.Engine.CIPHER, transformation));
        } catch (GuardException e) {
            throw e;
        } catch (Exception e) {
            throw new GuardException("可信加密实例化失败: " + transformation, e);
        }
    }

    public static Mac mac(String algorithm) throws GuardException {
        Guard g = Guard.get();
        g.requireOpen();
        try {
            return Mac.getInstance(algorithm,
                    g.providers().require(TrustedProviders.Engine.MAC, algorithm));
        } catch (GuardException e) {
            throw e;
        } catch (Exception e) {
            throw new GuardException("可信 MAC 实例化失败: " + algorithm, e);
        }
    }

    /** 生成可信 AES 密钥（KeyGenerator 本身也固定走 SunJCE）。 */
    public static SecretKey generateAesKey(int bits) throws GuardException {
        Guard g = Guard.get();
        g.requireOpen();
        try {
            KeyGenerator kg = KeyGenerator.getInstance("AES",
                    g.providers().require(TrustedProviders.Engine.KEY_GENERATOR, "AES"));
            kg.init(bits, g.drbg());
            return kg.generateKey();
        } catch (GuardException e) {
            throw e;
        } catch (Exception e) {
            throw new GuardException("可信 AES 密钥生成失败", e);
        }
    }

    /**
     * AES-GCM 一站式加密：IV 由可信 DRBG 现场生成（绝不复用），
     * 返回 IV || 密文(含 tag)，并把 AAD 绑定进认证标签。
     */
    public static byte[] aesGcmSeal(SecretKey key, byte[] plaintext, byte[] aad)
            throws GuardException {
        try {
            byte[] iv = randomBytes(12);
            Cipher c = cipher("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
            if (aad != null) {
                c.updateAAD(aad);
            }
            byte[] ct = c.doFinal(plaintext);
            byte[] out = new byte[iv.length + ct.length];
            System.arraycopy(iv, 0, out, 0, iv.length);
            System.arraycopy(ct, 0, out, iv.length, ct.length);
            return out;
        } catch (GuardException e) {
            throw e;
        } catch (Exception e) {
            throw new GuardException("AES-GCM 加密失败", e);
        }
    }

    public static byte[] aesGcmOpen(SecretKey key, byte[] sealed, byte[] aad)
            throws GuardException {
        try {
            byte[] iv = new byte[12];
            System.arraycopy(sealed, 0, iv, 0, 12);
            Cipher c = cipher("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
            if (aad != null) {
                c.updateAAD(aad);
            }
            return c.doFinal(sealed, 12, sealed.length - 12);
        } catch (GuardException e) {
            throw e;
        } catch (Exception e) {
            throw new GuardException("AES-GCM 解密失败(数据可能被篡改)", e);
        }
    }

    // ---------------------------------------------------------------
    // 密钥工厂 / 密钥对生成（保证 KeyFactory 等不被恶意提供者接管）
    // ---------------------------------------------------------------

    public static KeyFactory keyFactory(String algorithm) throws GuardException {
        Guard g = Guard.get();
        g.requireOpen();
        try {
            return KeyFactory.getInstance(algorithm,
                    g.providers().require(TrustedProviders.Engine.KEY_FACTORY, algorithm));
        } catch (GuardException e) {
            throw e;
        } catch (Exception e) {
            throw new GuardException("可信 KeyFactory 实例化失败: " + algorithm, e);
        }
    }

    public static KeyPair generateKeyPair(String algorithm, int keySize) throws GuardException {
        Guard g = Guard.get();
        g.requireOpen();
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance(algorithm,
                    g.providers().require(TrustedProviders.Engine.KEY_PAIR_GENERATOR, algorithm));
            kpg.initialize(keySize, g.drbg());
            return kpg.generateKeyPair();
        } catch (GuardException e) {
            throw e;
        } catch (Exception e) {
            throw new GuardException("可信密钥对生成失败: " + algorithm, e);
        }
    }

    public static PrivateKey loadPrivateKey(String algorithm, KeySpec spec) throws GuardException {
        try {
            return keyFactory(algorithm).generatePrivate(spec);
        } catch (GuardException e) {
            throw e;
        } catch (Exception e) {
            throw new GuardException("可信私钥装载失败: " + algorithm, e);
        }
    }

    public static PublicKey loadPublicKey(String algorithm, KeySpec spec) throws GuardException {
        try {
            return keyFactory(algorithm).generatePublic(spec);
        } catch (GuardException e) {
            throw e;
        } catch (Exception e) {
            throw new GuardException("可信公钥装载失败: " + algorithm, e);
        }
    }
}
