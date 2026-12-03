# Luoshu 联动接口

Luoshu 直接连接插件 HTTP 服务的 `POST /luoshu/v1`，无需启动 `bridge/binja_mcp_bridge.py`。保留既有端点兼容。

请求体上限 64 KiB，不接受浏览器跨域和分块请求。所有请求使用 `schema: "luoshu.bn.v1"` 和 `command`。服务每次启动生成新的 `session_id`；`list_binaries` 返回目标路径和稳定 `view_id`，其他请求可指定两项固定目标。多个文件打开时必须指定目标，不使用 basename 或共享 `current_view` 隐式切换。

支持 `snapshot`、`resolve_point`、`function`、`disasm`、`pseudocode`、`xrefs`、`il`、`cfg`、`navigate`、`set_cmt` 和 `set_name`。静态地址统一使用字符串 `address`。`resolve_point` 另需 `address_type: "bn_address" / "file_offset"`。注释和名称使用 `text`。

后续查询可以携带快照的 `revision` 检测内容、布局和架构变化。目标关闭或替换、服务重启后旧标识失效。`expected_file_offset` 额外核验目标地址的真实文件映射。BSS 和歧义映射明确返回错误。

只有当前 raw 视图与原始磁盘文件的完整 SHA-256 一致时才公开输入摘要。数据库文件不作为原始输入；缺失或不可读原始输入时 `identity_status` 保持 `unknown`。身份核验限制为 512 MiB / 每次 5 秒。

IL 支持 `level: "llil" / "mlil" / "hlil"` 和布尔 `ssa`，返回实际指令、表达式索引、机器地址、操作名称及宽度。尚未提供完整操作数树和定义/使用关系，`operand_semantics` 保持 `unknown`。每次查询 `limit` 为 1..4096，默认 256。不等待分析全库完成；目标函数需预先分析。

IL / 伪代码在获取表示前核验函数跨度，默认 `max_function_bytes:32768`，可显式提高至 16 MiB。超过预算直接返回错误，不静默回退到另一种 IL 或非 SSA 表示。

数据库注释和函数重命名不保存原始文件；本接口不支持字节补丁。界面定位通过主线程调度，等待最多 5 秒。客户端取消不能撤销已完成的数据库修改。

接口测试独立加载模块，避免插件导入时启动服务或自动安装 MCP 客户端配置：

```text
python -m unittest discover -s tests -p test_luoshu_api.py -v
```
