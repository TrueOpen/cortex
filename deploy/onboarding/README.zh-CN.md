# 安装和体检 GPU 节点

检查机器 → 安装 → 你自己签名登记 → 启动。

```
./node.sh models                                             # 支持哪些卡和模型
sudo ./node.sh doctor --network net.json                     # 只体检，不改动
sudo ./install.sh --operator trueopen1... --network net.json --public-host <外网地址>
sudo ./node.sh next-steps                                    # 需要你签名的交易
sudo ./node.sh start | status | pause | resume | stop | rollback
```

安装脚本先体检，有不合格项就什么都不改。之后安装系统软件、节点程序、登记过的模型文件、引擎包、密钥、证书、配置和服务。重跑时已完成的步骤会跳过。

它不启动节点，不要你的操作者私钥，也不替你发交易。`start` 会再体检一次，并核对链上的服务地址账户、保证金、模型声明和环境类，缺一项就不启动。停机前要先 `pause`，等订单做完；有订单时停机可能被罚保证金。

## 你要准备什么

- 网络文件：复制 `networks/testnet.example.json` 填写。网关名单从链上读。
- `cortexd` 和 `cortexctl`：在网络文件里写地址和 SHA-256，或用 `--bin-dir` 指向自己编译的（`make build`）。
- 推理引擎包：格式见 [engines/README.md](engines/README.md)。**目前还没有公开发布的引擎包，所以安装会停在这里。**

## 支持表

`support-table.json` 只列做过标定并登记上链的卡和模型，其他一律未支持。标为 `ask_first` 的要先和 TrueOpen 确认，再加 `--accept-ask-first`。

## 密钥

服务密钥在本机生成，加密保存在 `keys/`，权限 600，不会显示。请备份整个目录；`rollback` 不会删它。密码和密钥放在一起是为了断电后能自动恢复，所以它只能防止密钥文件单独泄露，防不了机器被别人控制。服务密钥不能取走保证金或收益。

## 没有验证过的

真实引擎包、支持表里的真实显卡、平台模板、已登记节点的完整启动、真实接单。
