# tax-crypto-guard — 税控开票客户端 JCA 加固框架

## 1. 要解决的问题

厂商加密库以 JCA Provider 形式打包进客户端，加载时执行
`Security.insertProviderAt(self, 1)` 把自己插到提供者列表最前面，导致
`MessageDigest.getInstance("SHA-256")`、`new SecureRandom()`、
`Signature.getInstance(...)` 等**单参数、依赖提供者搜索顺序**的调用全部被它接管；
其随机数实现可预测。本框架让客户端自身的关键密码运算只使用 JDK 内置的可信实现，
并在启动与运行期持续自检，同时**不影响厂商开票 API 的正常功能**。

## 2. 可信范围（设计决策）

| 提供者 | 所属运行时模块 | 承担引擎 |
|---|---|---|
| `SUN` | `java.base` | 摘要、SecureRandom(DRBG/SHA1PRNG)、KPG、KeyFactory |
| `SunRsaSign` | `java.base` | RSA 签名、RSA KPG/KeyFactory |
| `SunEC` | `jdk.crypto.ec`（部分发行版在 `java.base`） | EC/Ed25519 签名与密钥 |
| `SunJCE` | `jdk.crypto.cryptoki`（部分发行版在 `java.base`） | Cipher、Mac、对称密钥 |

不可信：classpath/modulepath 上的一切第三方提供者（含厂商库）。厂商提供者
**保留注册、不摘除、默认不重排**，其开票 API 的内部调用链完全不变。

身份锚点四要素（启动与每次取用都核验）：
提供者名称 + 实现类全限定名 + 运行时模块白名单 + 非应用类加载器（null 或 platform）。
应用 classpath 上的 jar 无法声明同名 JDK 模块，因此无法冒名。

## 3. 架构与防护链

```
premain(BootstrapAgent) 或 main 首行
        │
        ▼
Guard.bootstrap()
   ├─ TrustedProviders.bootstrap()  解析+身份核验，缓存强引用 Provider 对象
   ├─ KnownAnswerTests.runAll()     10 项全量 KAT（含 NIST/RFC 公开向量交叉核对）
   ├─ RngHealth.runAll()            生产 DRBG 输出健康检查
   └─ Watchdog 守护线程             周期：提供者快照 diff + 快速 KAT + RNG 健康
        │
业务代码 ──► TrustedCrypto（唯一网关）
             ├─ Guard.requireOpen() 失守闸门（fail-closed）
             └─ getInstance(alg, 显式可信 Provider)  ← 不经过提供者顺序搜索
```

关键机制对应题述难点：

1. **提供者顺序运行中被再次改动** —— 网关永远用双参数 `getInstance` 直传缓存的
   可信 Provider 对象，JCA 不做顺序搜索，任何 `insertProviderAt/removeProvider`
   都无法重定向网关调用；看门狗的列表快照 diff 另负责把变更作为事件报出。
2. **同一算法名在不同提供者下行为有差异** —— 算法→提供者是路由表内一对一固定绑定
   （如 `SHA256withRSA` 永远走 `SunRsaSign`），并由 KAT 锁死该绑定下的输出行为。
   未登记算法一律拒绝（白名单制）。
3. **启动与运行期自检发现替换** —— 启动全量 KAT 任一失败即拒绝启动（agent 模式
   `halt(91)`）；运行期看门狗复跑快速 KAT，可发现"对象身份没变、输出已被污染"的
   热替换；RNG 另有差分多样性、卡方频率、种子独立性、游程四项统计/结构检测。
4. **厂商开票不受影响** —— 不删除不重排，`VendorInvoiceSdk` 演示证明开票链路照常，
   EVILTAX 始终留在提供者列表中。

## 4. 集成方式

### 方式 A：Java Agent（推荐）

```bash
java -javaagent:tax-crypto-guard.jar -jar 开票客户端.jar
```

premain 先于任何应用类（含厂商库静态初始化）执行，保证基线干净。
启动自检失败会终止 JVM，杜绝带伤运行。

### 方式 B：main 首行手动引导（无法加 agent 时）

```java
public static void main(String[] args) throws Exception {
    Guard.bootstrap();          // 必须在任何密码调用、任何厂商类加载之前
    // ...原有业务
}
```

### 业务代码改造

把关键密码调用全部收敛到 `TrustedCrypto`：

```java
byte[] digest = TrustedCrypto.sha256(data);
byte[] nonce  = TrustedCrypto.randomBytes(16);
byte[] sig    = TrustedCrypto.sign("SHA256withRSA", privateKey, data);
boolean ok    = TrustedCrypto.verify("SHA256withRSA", publicKey, data, sig);
byte[] sealed = TrustedCrypto.aesGcmSeal(key, plain, aad);
```

代码审计规则：业务模块禁止出现单参数 `getInstance`、`new SecureRandom()`、
`Security.addProvider/insertProviderAt`（可配合 ArchUnit/PMD 自定义规则强制）。

### 配置（系统属性，均为可选）

| 属性 | 默认 | 说明 |
|---|---|---|
| `taxguard.failClosed` | `true` | 失守后是否拒绝网关调用（false 仅排查用） |
| `taxguard.watchdogMs` | `5000` | 看门狗轮询间隔；`<=0` 关闭后台线程 |
| `taxguard.reorderProviders` | `false` | 是否把可信提供者前置（默认保持厂商环境不变） |
| `taxguard.rngDrbgStrength` | `256` | DRBG 强度 |
| `taxguard.rngSampleSize` | `256` | RNG 健康检查样本量 |

## 5. KAT 向量管理

- 摘要/HMAC 向量来自 FIPS 180-4 与 RFC 4231，可独立复核；
- 签名/AES-GCM/SHA1PRNG 向量由 JDK 内置实现一次性生成并固化，
  生成器在 `tools/GenerateVectors.java`，重新生成：`./build.sh vectors`；
- 向量回填在 `KnownAnswerTests`，`vectorsAreBaked()` 防止占位向量误判通过；
- 升级 JDK 大版本后应重跑生成器并评审差异（实现类/模块改名会被启动自检直接拦下）。

## 6. 攻防演练（本仓库自带）

`com.taxguard.demo.AttackDemo` 四个场景：

1. 模拟厂商库加载即插队 —— 默认调用被劫持，网关仍命中 SUN 且输出符合 FIPS，
   看门狗产生 `UNTRUSTED_PROVIDER_ADDED` 告警；
2. 运行期摘除可信提供者 —— `TRUSTED_PROVIDER_REMOVED`（CRITICAL），
   fail-closed 拦截后续全部网关调用；
3. 运行期输出污染（注入错误标准答案模拟 SPI 热替换）——
   `RUNTIME_KAT_FAILED`（CRITICAL），且污染前零误报；
4. 厂商开票 SDK 全程成功，EVILTAX 不被摘除。

另含 `RngHealthCheckDemo`：可预测计数器 RNG 被三项独立检测抓出，可信 DRBG 全通过。

运行：

```bash
./build.sh            # 编译（-Xlint:all -Werror）、打包、两种启动方式演练、RNG 专项
./build.sh vectors    # 仅重新生成 KAT 向量
```

## 7. 边界与注意事项

- 统计型 RNG 检测是身份锚点与确定性 KAT 之外的**兜底**，不能证明熵源绝对安全，
  只能高概率发现退化/可预测实现；生产随机数的根信任仍是 SUN 的 DRBG 身份。
- fail-closed 后的恢复策略是**重启进程并重新全量 KAT**，框架不做在线"自愈"，
  避免在已污染进程内信任任何状态。
- 看门狗是轮询模型（JCA 没有提供者变更回调），检测延迟等于轮询间隔；
  网关的显式 Provider 路由是不依赖轮询的主防线，轮询只负责发现与告警。
- 若 JDK 裁剪（jlink）移除了 `jdk.crypto.ec`/`jdk.crypto.cryptoki`，
  启动自检会快速失败，需在 jlink 配置中保留这些模块。
- 本框架不尝试修补厂商库自身的密码缺陷（如其内部继续使用可预测 RNG），
  只保证**客户端自有密钥运算**不经由不可信路径；厂商链路的风险应通过合同与
  供应链流程另行约束。
