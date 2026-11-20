# OCI Image Volumes

在隔离站点之间搬运单个容器镜像。发送端上传未压缩的单清单 OCI Image
Layout tar 和介质的**单卷字节上限**，一次下载得到一个归档：内含数据卷、
一个校验卷和 JSON 清单；每卷都在上限之内。接收端上传清单和收到的卷，
得到恢复出的**原包**（与上传的 layout tar 逐字节相同）。

接收端还可用 `/unpack` 把 layout tar 还原成 `rootfs.tar`（见下文）。

## 快速开始（docker compose）

```bash
docker compose up --build
```

服务监听 <http://localhost:8000>，打开 <http://localhost:8000/docs>。

命令行等价操作：

```bash
# 1. 发送端：取样例镜像，按 16 KiB 单卷上限分卷
curl -OJ http://localhost:8000/sample-image             # sample-image.tar
curl -F "file=@sample-image.tar" \
     -F "volume_limit=16384" -OJ \
     http://localhost:8000/split                         # volumes.tar

# 2. 把 volumes.tar 拆成单个文件，逐卷过介质
mkdir transfer && tar -xf volumes.tar -C transfer
ls transfer                                              # manifest.json volume-*.bin

# 3. 接收端：上传清单和收到的卷（卷名保持不变）
curl -F "manifest=@transfer/manifest.json" \
     -F "volumes=@transfer/volume-0.bin" \
     -F "volumes=@transfer/volume-1.bin" \
     -F "volumes=@transfer/volume-2.bin" -OJ \
     http://localhost:8000/restore                       # package.tar（原包）
```

本地开发（不用 Docker）：

```bash
pip install -r requirements-dev.txt
uvicorn app.main:app --reload
pytest                 # 运行测试
```

## API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `POST` | `/split` | 上传未压缩的单清单 OCI Image Layout tar 与 `volume_limit`（单卷字节上限）；校验镜像后返回一个归档（数据卷 + 校验卷 + `manifest.json`），任何一卷都不超过上限；失败返回 400，不返回任何卷 |
| `POST` | `/restore` | 上传 `manifest` 与任意多个 `volumes`；按清单恢复原包并在接收端重新做同样的镜像校验，成功返回 `package.tar`（即原包）；失败返回 400，不返回文件 |
| `POST` | `/unpack` | 上传 OCI Image Layout tar（单 manifest），返回 `rootfs.tar`；任何校验/解包失败返回 400 |
| `GET` | `/sample-image` | 下载样例镜像（单清单、两层，含删除、opaque、硬链接覆盖） |
| `GET` | `/healthz` | 健康检查 |

## 分卷协议

发送端先按与接收端**相同**的规则校验镜像（见下节），随后把原包按
`volume_limit` 切成数据卷 `volume-0.bin`、`volume-1.bin`……，再生成**恰好
一个**校验卷（编号最大）。校验卷是全部数据卷按字节异或、按最长数据卷
长度补零的结果，因此任意**一卷**（数据卷或校验卷）缺失或损坏都能由其余
卷重建。清单记录每个卷的编号、长度、SHA-256，以及原包的长度和 SHA-256。

接收端的规则：

- 卷号取自文件名（`volume-<n>.bin`）；只有长度和 SHA-256 都与清单中该
  编号完全一致的卷才算合格。名字没有编号的文件仅在其内容唯一对应某个
  仍缺失的卷号时才被采纳。
- 同一编号收到多份时只算一份：任一副本合格即该卷存在，多余的副本不会
  顶替别的编号。长度或摘要不符的卷一律视为缺失。
- 缺 0 卷或 1 卷时仍输出恢复出的原包（缺一卷由校验卷重建）；缺两卷及
  以上只返回错误。
- 恢复出的原包长度或 SHA-256 任一与清单不符，只返回错误，不输出文件。
- 恢复出的原包会再次接受与发送端相同的镜像校验（blob 大小 / SHA-256、
  config 的 `diff_id`），失败只返回错误。

## 镜像校验与还原语义（`/unpack`）

收发两端的镜像校验完全一致：

- **完整性校验**：index.json 引用的 manifest blob、manifest 引用的 config
  与各 layer blob 都会核对**存在性、字节大小、SHA-256**；每个 layer 解压后
  （gzip 层先解压）再与 config 中 `rootfs.diff_ids` 逐一核对。层数与
  diff_ids 数量不一致、摘要不符、缺块、损坏，整次请求报错。
- **按块读写**：分卷、恢复和体积较大数据的校验一律按块读写；镜像校验时
  blob 与解压后的层数据只经过内存缓冲（`io.BytesIO` / 固定大小块），不会
  整包读入内存，也不会在请求之间共享。
- **层格式**：支持未压缩层（`...layer.v1.tar`）与 gzip 层
  （`...layer.v1.tar+gzip`，含 docker 对应 mediaType）。
- **按清单层序还原**：普通文件、目录、符号链接、硬链接与权限位（含
  setuid/sgid/sticky）；目录权限与 mtime 在全部层应用完后统一设置，避免
  只读目录阻断同层/上层写入。
- **whiteout / opaque**：每层先扫描全部条目，把 `.wh.<name>` 与
  `.wh..wh..opq` 的删除动作**只作用于下层文件系统**，然后再写入本层新
  内容。因此删除标记在层内的位置（文件前/后）不会影响同层新增文件。
- **硬链接覆盖安全**：新文件先写临时文件再 `rename` 替换，绝不原地截断，
  所以覆盖硬链接的一端时，另一端保留原字节。输出 tar 中仍共享 inode 的
  硬链接会以硬链接条目保留。
- **路径安全**：条目路径拒绝绝对路径与 `..`；符号链接目标（绝对目标按
  rootfs 内解释）与硬链接目标经解析后必须落在隔离目录内，写入前再随
  符号链接逐层解析校验，任何逃逸都会让整次请求失败。
- **请求隔离**：每个请求使用独立临时目录，失败即清理，成功响应发送后
  清理；请求之间互不影响。

## 样例镜像内容

两层（第一层 gzip，第二层未压缩），用于验证上述语义：

- 下层文件 `app/config.txt`、`app/data/remove.txt` 被 whiteout 删除；
- `secret/` 被标记 opaque：下层的 `secret/token.txt` 消失，同层新增的
  `secret/public.txt` 保留；
- `app/data/rebuilt.txt` 在同层先写新内容、后出现其 whiteout —— 新内容
  必须保留；
- `bin/tool` 与 `bin/tool-link` 在下层是同一硬链接，上层只覆盖
  `bin/tool`（`tool-v2`），`bin/tool-link` 必须仍是 `tool-v1`；
- 相对符号链接 `bin/tool-alias -> tool` 与绝对符号链接
  `etc/motd-link -> /etc/motd`；
- 权限位：`bin/tool` 0755、`secret/` 0700。

## 环境变量

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `UNPACK_WORKDIR` | `$TMPDIR/oci-unpacker` | 请求临时目录与样例镜像存放位置 |
