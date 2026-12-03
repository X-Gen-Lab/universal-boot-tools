# Universal Boot Tools

离线制品工具，为 MCU 生成单组件签名镜像 UFI1 或多组件发布包 UFR1。设备在擦除前验证封套，在激活和启动时验证介质上的实际字节。发布端可以离线运行。

## 安装

需要 Python 3.11 或更新版本和可调用的 OpenSSL 3。使用虚拟环境；需要 AES-256-GCM 发布包时安装 `.[crypto]`。

```sh
git clone https://github.com/X-Gen-Lab/universal-boot-tools.git
cd universal-boot-tools
python -m venv .venv
. .venv/bin/activate
python -m pip install '.[crypto]'
uff-image --help
uff-release --help
```

## 签署与复核一份镜像

以下命令在私有工作目录执行。示例中的 product、component 和链接地址要与目标板生成的 profile 一致。开发密钥只能用于对应开发设备；生产签名私钥保留在授权的发布环境。

```sh
uff-image keygen --private dev.pem --public dev.pub
uff-image pack --private dev.pem --input app.bin --output app.ufi \
    --vendor 1 --product 2 --component 3 --key-id 1 --counter 7 \
    --version 2.1.0-rc.1 --min-boot 1.0.0-rc.1 --link-address 0x08010200
uff-image verify --public dev.pub --input app.ufi
uff-image inspect --input app.ufi
```

`inspect` 读取公开字段；`verify` 使用指定公钥检查签名和负载摘要。设备还会按自身产品策略检查标识、硬件修订、用途、安全计数器和执行地址。算法采用 SHA-256 与 P-256 ECDSA。可选变换属于发布包层，网关还原标准 UFI1 后，设备仍使用同一个验证入口。

## 整机发布

`uff-release build` 接受组件清单、部署规则、发布密钥编号和输出文件。签名覆盖组件身份、版本依赖、制品摘要、编码描述和发布序列。`uff-release verify` 使用被授权的公钥和产品策略逐项复核，再向主机编排器提供可部署字节。压缩使用 zlib，差分需要指定且通过摘要验证的基线，AES-256-GCM 需要被授权的本地解密密钥。在线升级由独立仓负责。[协议与示例](https://github.com/X-Gen-Lab/universal-boot/blob/main/docs/reference/release.md) · [在线主机](https://github.com/X-Gen-Lab/universal-boot-host)

普通成员以 64 KiB 分块直接写入输出目录内的私有暂存文件。构建器在读取时验证 UFI1、计算签名清单所需的摘要，再以原子替换提交完整 UFR1。输出目录应预留暂存成员和新包两份空间。启用变换时按单个组件处理，单镜像上限为 32 MiB，所有解码后组件合计上限为 128 MiB。主机编排所用的 `verify()` 仍返回完整的已认证组件集合。

## 开发

```sh
python -m unittest discover -s tests -v
python -m pip wheel --no-deps . -w dist
```

在 Linux 上用相同签名输入与 RC1 比较构建峰值 RSS。两个目录均应包含工具源码或已安装的 Python 模块。每个版本分别在独立进程打包 2 个、8 个 4 MiB 普通成员。脚本使用另一版验证器逐项核对镜像摘要，输出 JSON。候选版在两种负载间允许 8 MiB 的峰值波动。

```sh
python3 benchmarks/release_memory.py --baseline-root ../universal-boot-tools-rc1 \
    --candidate-root . --output release-memory.json
```

版本源为 `VERSION`，采用 SemVer 2.0.0。Python wheel 依据 PEP 440 规范化先行版本。许可证为 MIT。[设备格式合同](https://github.com/X-Gen-Lab/universal-boot/blob/main/src/image/README.md)

## Studio SDK

公共接口位于 `uff_tools.api`。应用可使用 `ImageRequest`、`build_image`、`verify_image`、`build_release` 和 `verify_release`。命令 `uff-build` 与桌面向导共享镜像构建逻辑。板卡配置规则与器件数据取自 Core 提交 `464a48da2f87d83e1519ff2682e92b666013a90d`。

GitHub Releases 随版本提供 wheel、SHA256SUMS 和 provenance.json。构建使用标签对应提交的 SOURCE_DATE_EPOCH 和 pyproject.toml 锁定的构建后端，流水线比较两次独立源码导出的 wheel。
