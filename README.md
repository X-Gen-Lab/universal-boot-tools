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

## 开发

```sh
python -m unittest discover -s tests -v
python -m pip wheel --no-deps . -w dist
```

版本源为 `VERSION`，采用 SemVer 2.0.0。Python wheel 依据 PEP 440 规范化先行版本。许可证为 MIT。[设备格式合同](https://github.com/X-Gen-Lab/universal-boot/blob/main/src/image/README.md)
