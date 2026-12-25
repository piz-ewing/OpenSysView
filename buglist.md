# OpenSysView 基础漂移问题清单

本文件持续跟踪容易被后续改动“按葫芦浮起瓢”的基础行为漂移问题。它不是普通 TODO：每一项都对应一个已经暴露过的根本原因、必须保持的不变量，以及防止复发的回归测试。

## 维护规则

1. **先查再改**：修改列表、树、表格、浮层、异步刷新或系统采集相关代码前，先读本文件对应领域。
2. **修复必须入库**：新增或修改条目时写清楚根本原因、修复提交、守护测试和验证方式。
3. **回归测试必须先红后绿**：修复前确认测试能复现旧问题（至少在一个旧提交或去掉修复后失败），修复后通过；只覆盖内部 helper 或只验证“不报错”不算完成。
4. **禁止静默删除**：已修复条目保留记录；如果问题复发，在同一项补充“复发记录”、漏测原因和新增测试，而不是简单重置状态。
5. **相关提交一起跑**：涉及 CPUI 的改动同时更新 `E:\workspace\cpui` 的测试和 OpenSysView 的 `Cargo.lock`，两边测试通过后再推送。

## 核心不变量清单

- [ ] 进程新增/退出高亮时长为 **1 秒**（不引入独立到期刷新定时器）；`show_exited_processes` 勾选时退出项保留除外。
- [ ] 表格行悬停按屏幕行槽定位，行增删/滚动时指针所在槽位保持高亮；指针位于菜单、右键菜单或其他更高层浮层上时，底层表格不 hover。
- [ ] 列表行底色与文字选中色必须由同一选中集合驱动；按下一行的同一帧同步主选中索引和 CPUI 选择集合，不能出现旧行底框已撤但白字残留。
- [ ] 进程树和通用列表选中行按稳定 key 锚定数据和屏幕位置；悬停不作为锚点；选中数据消失时清空选择，不保留无限退出占位。
- [ ] 程序化表格选中（树展开、定位文件/注册表路径、目录切换）必须等待目标行出现；不能因旧的选中 key 未更新而回退导航。
- [ ] 异步目录/值列表结果到达时才原子替换右表数据和选择；加载期间不能先清空选中造成闪烁。
- [ ] 注册表树按层加载：展开一个键只枚举该键的直接子键；折叠节点只放占位，不为判断是否有子项而预先遍历下一层。
- [ ] 文件管理双击右侧文件夹必须进入该目录（双击文件仍交给系统打开）；左侧切换目录时右侧列表原子替换，选中底色与文字始终同步。
- [ ] 程序化定位路径展开左侧文件/注册表树时，必须同步更新 `table_collapsed`；树构建完成前不能被展开状态同步逻辑反向折叠，定位后选中应落到目标节点。
- [ ] 中国红主题工具栏管理员盾牌脉冲必须有明确对比色（亮金底/边 + 白色图标），不能只靠红底上的相近红色 accent。
- [ ] 主题/装饰不得引入每帧全窗口重绘、不稳定 Bitmap key 或独立动画定时器；CPU 占用保持与普通主题同量级。
- [ ] 管理员盾牌脉冲按被动来源去重，并在页面/标签切换时释放 latch；脉冲结束后无冷却；切换到新视图时新来源可立即开始或重启脉冲，安全日志与程序日志等标签来回切都能显示提示。
- [ ] 系统后端错误必须保留可分类的 Win32/HRESULT/NTSTATUS/IO 错误码；权限拒绝不能被压成 generic `BackendError::other(String)` 而绕过管理员提示。
- [ ] 所有带被动刷新来源的视图（属性窗口/检查器标签、驱动信息/NDIS 窗口、hosts 文件标签）进入或切换标签时必须释放管理员提示 latch；后台任务权限不足错误应统一走 `handle_app_error_ref` 的被动分支。

## 已修复 / 持续守护项

| ID | 领域 | 问题与根本原因 | 当前不变量 | 守护测试 | 状态 |
| --- | --- | --- | --- | --- | --- |
| BL-001 | 进程生命周期 | 高亮时长曾被误改为 3 秒；历史实现还有独立到期刷新定时器导致新增/退出行闪烁。 | `NEW_HIGHLIGHT_DURATION`、`EXIT_HIGHLIGHT_DURATION` 均为 1 秒；到期清理不依赖 UI 定时器改树。 | `domain::lifecycle::tests::new_process_highlights_for_one_second_after_baseline`、`domain::lifecycle::tests::exit_row_is_removed_after_one_second_unless_keep_exited` | 已修复（`d9dd6ec`） |
| BL-002 | 表格悬停 / 浮层 | 位置悬停覆盖 `hit.hovered` 时绕过 CPUI 的顶层命中层级，鼠标沿菜单项移动会让下方列表高亮跟随；同时槽位用 `index*row_height-offset` 反推，非整行滚动会跳槽。 | 槽位用屏幕行槽几何计算；hover 仅在表格拥有指针顶层时生效，浮层拥有指针时底层 `hovered=None`。 | CPUI `ui::table::tests::hover_slots_follow_rows_across_fractional_scroll_and_compensation`、`controls::secondary_click_selects_the_row_and_opens_the_table_menu`（去掉遮挡检查时失败 `Some(4) != None`） | 已修复（CPUI `83e4c46` + `9e30319`） |
| BL-003 | 表格/树程序化选中 | `pending_table_select` 目标行暂时不存在时被立即移除，导致树重建或异步列表到达后选中丢失。 | 目标行出现前保留 pending key；用户手动选择或目标出现后消费；用户选择清除未完成 pending。 | `ui::controls::table::system_filter_tests::pending_table_selection_waits_for_its_row_to_appear` | 已修复（`c5ad1d3`） |
| BL-004 | 文件管理导航 / 列表切换 | 右侧双击文件夹走 `navigate_fs_dir` 后，左侧树仍保留旧目录选中 key，`apply_fs_tree_selection` 把它当作用户选择，把 `k_fs_dir` 改回旧目录；右侧列表切换原先也会先清选择再等异步结果。用户看到的“左侧切换目录闪烁”实际是 BL-006 的选中底色/文字不同步，本项修复导航回退并保留原子切换。 | 程序化导航期间不采信过期树选中；右侧选择只在对应新目录结果到达时原子清理，新列表加载中保留旧选中直到替换。 | `ui::pages::storage::tests::stale_tree_selection_cannot_override_pending_navigation`、`left_tree_selection_keeps_the_right_selection_until_new_rows_arrive`、`user_tree_selection_still_navigates` | 已修复（`1f5c2af`） |
| BL-005 | 注册表树懒加载 | `build_registry_node` 对每个子键调用 `registry_has_subkeys` 判断展开箭头，展开一层会打开遍历下一层所有键（HKCR 等巨大节点极慢）。 | 折叠节点只给空 children 占位；仅对 `open` 中的节点调用一次子键枚举，按层展开。 | `ui::pages::storage::tests::registry_tree_lists_only_opened_layers` | 已修复（`1f5c2af`） |
| BL-006 | 通用表格选中样式（4 个存储列表及所有 `table_pane`） | 按下新行时手动更新了 `row_selection`，但主 `selected` 索引要等释放/抬起事件才更新；行文字高亮却用 `selected_before || rendered_row_sel`，而 CPUI 底框只看 selection set，导致旧行先失去底框只剩白字，下一帧才变黑。 | 按下帧同时更新主选中索引与选择集合；行文字选中色只跟随 CPUI 绘制底框所用的同一选择集合。 | `ui::controls::table::system_filter_tests::pressing_a_row_updates_selected_index_with_the_selection_set`（去掉同步时失败 `Some(0) != Some(1)`） | 已修复（`c5ad1d3`） |
| BL-007 | 文件/注册表树定位路径 | `expand_fs_tree_for_path` / `expand_registry_tree_for_path` 只写 `k_fs_open` / `k_reg_open`，没有同步 `table_collapsed`；下一帧 `sync_fs_tree_expansion` / `sync_registry_tree_expansion` 把仍折叠的父节点判成“用户折叠”并从 open 集合移除，路径树无法展开，pending 选中等不到目标行，左右视图分离，只能点多次上一层直到命中已有节点才恢复。 | 程序化展开路径时同步从对应 `table_collapsed` 移除各层节点，使可见折叠状态与 open 集合一致再触发树重建。 | `ui::pages::storage::tests::programmatic_path_expansion_is_not_collapsed_by_tree_sync` | 已修复（`64786a7`） |
| BL-008 | 管理员盾牌脉冲 / 日志标签 | 四个日志标签原先共用 `with_auto_refresh("log_tab", ...)` 被动来源，`AdminHintState` 按来源 latch 且只切主页面/内核标签时重置；在安全日志与程序日志间来回切不会清掉 latch，后续被动权限不足不再触发盾牌脉冲。 | 日志标签使用独立 passive scope；切换日志标签（以及系统检测页左侧标签）时调用 `admin_hint.reset_latch()`；脉冲结束后无冷却；导航释放 latch 后新来源可立即开始或重启脉冲，同来源重复被动失败继续去重。 | `ui::pages::check::tests::switching_log_tab_releases_admin_hint_latch` | 已修复（`2988714` + `932a4a1`） |
| BL-009 | 管理员盾牌脉冲 / 同类来源审计 | 审计发现同样依赖 `AdminHintState` latch 的视图：`process_properties` 属性窗口/进程页检查器各标签共享 scope 且切换标签/进程未 reset；进程网络 1s 自动刷新 scope 跟随属性标签；`driver_info` 两个标签及新窗口、`ndis_properties` 新窗口、`hosts_load` 多个 hosts 文件标签也未在进入/切换时 reset。 | 进入新窗口或切换上述标签/进程时调用 `admin_hint.reset_latch()`；同一视图内重复被动失败继续去重；新来源可立即开始或重启脉冲且无冷却。 | `ui::pages::check::tests::switching_log_tab_releases_admin_hint_latch`（日志标签代表路径）+ 代码审计 | 已加固（`2988714` + `932a4a1`） |
| BL-010 | 存储后台任务 / 被动权限提示 | `poll_storage_jobs` 对文件列表、注册表值、挂起文件操作等后台任务错误只 `log::warn!` + 清空/保留数据，没有经过 `handle_app_error_ref` 的被动分支，因此非管理员权限不足不会触发盾牌脉冲，也不走统一 presenter。 | 异步任务在 spawn 时捕获 `Invocation` 并随结果返回；结果属于当前路径时统一走 `handle_app_error_shared`（权限不足按主动/被动分流，其余走 presenter），再更新/清空表格；过期目录/路径结果丢弃不提示。 | `ui::pages::storage::tests::storage_directory_error_routes_to_admin_hint`、`storage_registry_values_error_routes_to_admin_hint`、`storage_pending_error_routes_to_admin_hint`（旧行为均无脉冲） | 已修复（`8cffa4d`） |
| BL-011 | 安全日志管理员提示 | `event_log::query_channel` 把 `EvtQuery` 的 `ERROR_ACCESS_DENIED (5)` 等错误压成 `BackendError::other(String)`，丢失错误码；`AppError::requires_elevation()` 返回 false，安全日志首次打开即使非管理员也永远不会启动盾牌脉冲（程序日志走 `BackendError::Io(PermissionDenied)` 所以正常闪）。 | 事件日志 API 失败保留 `BackendError::Win32 { api, code }`，日志仍记录可读错误文本；权限拒绝进入被动 `admin_hint` 分支。 | `windows::kernel::event_log::tests::event_log_access_denied_requests_elevation` | 已修复（`4bc9d15`） |
| BL-012 | 中国红主题 / 管理员盾牌脉冲 | 中国红浅色工具栏底色为红色 `0xa8292d`，原脉冲使用主题 accent 红色边框/底色叠加，图标也在暖白与金色间微调，脉冲几乎不可见。 | 中国红 VISUALS 提供 `toolbar_pulse` 数据：浅色亮金半透明底/浅金边/白图标，深色亮金底/金边/暖白图标；其他主题继续走 accent 派生脉冲。 | `ui::theme::tests::preset_assets_route_icons_wallpapers_and_decorations_by_table`（验证 China Red 提供 pulse 配色） | 已修复（`e735fd0`） |

## 复发记录

暂无。每次复发在此追加：日期、现象、根因、漏测原因、新增守护测试。
