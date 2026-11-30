#!/usr/bin/env bash
# 构建 tax-crypto-guard 并运行攻防演练。
# 用法: ./build.sh            编译 + 打包 + 演练
#       ./build.sh vectors    仅重新生成 KAT 向量（构建期动作，需人工回填）
set -euo pipefail

cd "$(dirname "$0")"

# JDK 自动探测：优先 JAVA_HOME，其次 Homebrew 的 openjdk@21
if [[ -z "${JAVA_HOME:-}" ]]; then
  for cand in \
    /opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home \
    /usr/lib/jvm/java-21-openjdk-amd64 \
    /Library/Java/JavaVirtualMachines/*/Contents/Home; do
    if [[ -x "$cand/bin/javac" ]]; then JAVA_HOME="$cand"; break; fi
  done
fi
: "${JAVA_HOME:?未找到 JDK，请设置 JAVA_HOME（要求 JDK 17+）}"
echo "使用 JAVA_HOME=$JAVA_HOME"
JAVAC="$JAVA_HOME/bin/javac"; JAVA="$JAVA_HOME/bin/java"; JAR="$JAVA_HOME/bin/jar"

if [[ "${1:-}" == "vectors" ]]; then
  mkdir -p build/tools
  "$JAVAC" -d build/tools tools/GenerateVectors.java
  "$JAVA" -cp build/tools GenerateVectors
  exit 0
fi

rm -rf build/classes dist
mkdir -p build/classes dist

echo "== 编译框架与演示代码 =="
find src -name '*.java' > build/sources.txt
"$JAVAC" -Xlint:all -Werror -d build/classes @build/sources.txt

echo "== 打包 agent jar =="
cp tools/MANIFEST.MF build/MANIFEST.MF
"$JAR" cfm dist/tax-crypto-guard.jar build/MANIFEST.MF -C build/classes .

echo "== 方式 A：以 -javaagent 启动（推荐，premain 先于一切应用类）=="
"$JAVA" -javaagent:dist/tax-crypto-guard.jar \
        -Dtaxguard.watchdogMs=400 \
        -cp build/classes com.taxguard.demo.AttackDemo

echo
echo "== 方式 B：无 agent，应用首行手动 bootstrap（兼容性回退路径）=="
"$JAVA" -Dtaxguard.watchdogMs=400 \
        -cp build/classes:dist/tax-crypto-guard.jar com.taxguard.demo.AttackDemo

echo
echo "== 专项：可预测随机数的健康检查检出验证 =="
"$JAVA" -cp build/classes com.taxguard.demo.RngHealthCheckDemo
