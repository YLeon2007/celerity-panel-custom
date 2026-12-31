# Changelog

## v1.6.109 · Восстановление после сбоя панели / Recovery after a panel failure

### RU

- Если панель остановилась во время применения цепочки или удаления связи на релее с L2TP, незавершённую операцию можно проверить и закончить из журнала применения. Панель предлагает только действие, которое подтвердила проверка узла: вернуть прежнее состояние, завершить восстановление или перезапустить Xray.
- После прерванного применения общую блокировку снимает прежняя кнопка, когда панель признает блокировку устаревшей. После прерванного удаления блокировка снимается в журнале. Если связь осталась, удалите её заново через новый предпросмотр.
- Восстановление доступно для операций, начатых в 1.6.109, и не для всех видов применения. Если после сбоя перезагрузился релей или сервер панели, оно может быть недоступно.
- При откате установки и при удалении L2TP панель убирает пустой каталог `/etc/systemd/networkd.conf.d`, если создала его сама.

### EN

- If the panel stops while applying a chain or deleting a link on a relay with L2TP, the unfinished operation can be checked and completed from the Apply journal. The panel offers only the action proved by the node check: restore the previous state, complete the recovery or restart Xray.
- After an interrupted Apply, the existing button releases the shared lock once the panel considers it stale. After an interrupted deletion, the lock is released in the journal. If the link remains, delete it again from a new preview.
- Recovery is available for operations started in 1.6.109 and does not cover every kind of Apply. It may be unavailable if the relay or the panel server was rebooted after the failure.
- When an L2TP installation is rolled back or L2TP is removed, the panel deletes the empty `/etc/systemd/networkd.conf.d` directory if the panel created it.

### zh-CN

- 如果面板在带有 L2TP 的中继上应用链路或删除连接时停止，可以在应用日志中检查并完成未结束的操作。面板只提供节点检查已确认的操作：恢复之前的状态、完成恢复或重启 Xray。
- 应用中断后，当面板判定共享锁已过期时，可用原有按钮解除。删除中断后，在日志中解除锁定。如果连接仍然存在，请通过新的预览重新删除。
- 恢复仅适用于在 1.6.109 中开始的操作，且不涵盖所有类型的应用。如果故障后中继或面板服务器重启过，恢复可能不可用。
- 回滚 L2TP 安装或移除 L2TP 时，如果 `/etc/systemd/networkd.conf.d` 目录由面板创建且为空，面板会将其删除。

## v1.6.108 · Подсчёт PPP-сессий / PPP session count

### RU

- Панель считает активные PPP-сессии по адресу, назначенному после CHAP, даже если `xl2tpd` предложил другой адрес. Две подтверждённые сессии одной учётной записи считаются отдельно. Если подсчёт не подтверждён, панель не показывает ноль.

### EN

- The panel counts active PPP sessions using the address assigned after CHAP, even when `xl2tpd` offered a different address. Two verified sessions for the same account are counted separately. An unverified count is not displayed as zero.

### zh-CN

- 面板使用 CHAP 认证后分配的地址统计活动 PPP 会话，即使 `xl2tpd` 提议的地址不同。同一账号的两个已确认会话分别计数。无法确认数量时，面板不会显示为零。

## v1.6.107 · Порты и PPP / Ports and PPP

### RU

- В 1.6.106 проверка порта на части узлов отвечала «не проверено», если `ss` показывал имя интерфейса рядом с адресом. Теперь панель разбирает такие строки и считает порт занятым независимо от интерфейса.
- Подсчёт PPP-сессий, изменение учётных записей и удаление L2TP больше не отказывают из-за старого неактивного блока CHAP, если его исходные байты подтверждает квитанция установки. Старый блок сохраняется.
- Трафик и подписку после применения цепочки панель пока не проверяет.

### EN

- In 1.6.106, the port check reported “not checked” on some nodes when `ss` printed an interface name with the address. The panel now parses those rows and treats the port as occupied regardless of interface.
- Counting PPP sessions, changing accounts and removing L2TP no longer fail because of an old inactive CHAP block when its original bytes are proved by the installation receipt. The old block is preserved.
- The panel does not yet verify traffic or subscriptions after applying a chain.

### zh-CN

- 在 1.6.106 中，如果 `ss` 在地址旁显示接口名称，部分节点的端口检查会返回“未检查”。现在面板能解析这些记录，无论套接字绑定到哪个接口，均将该端口视为已占用。
- 如果安装回执能证明旧的非活动 CHAP 块仍保留原始字节，统计 PPP 会话、修改账号和移除 L2TP 不再因此失败。旧块会保留。
- 应用链路后，面板暂不验证流量或订阅。

## v1.6.106 · Проверки цепочки и PPP / Chain and PPP checks

### RU

- До сохранения цепочки в мастере можно по кнопке проверить TCP- или UDP-порт на слушающем узле. Если порт занят, мастер предлагает альтернативу из того же снимка сокетов. Введённое значение меняется только по кнопке.
- Панель показывает, когда применение цепочки подтверждено. Трафик основного и Geo-маршрутов и выдачу подписки панель пока не проверяет.
- На странице L2TP по кнопке можно узнать число активных PPP-сессий релея. Ноль считается нормальным результатом; активные сессии не подтверждают нужный выход.

### EN

- Before saving a chain, click the port check button in the wizard to check the TCP or UDP port on the listening node. If the port is occupied, the wizard offers an alternative from the same socket snapshot and only changes the entered value when requested.
- The panel shows when the chain has been confirmed as applied. It does not yet verify main or Geo route traffic or subscription delivery.
- The L2TP page can count active relay PPP sessions on demand. Zero is a valid result. Active sessions do not verify the expected egress.

### zh-CN

- 保存链路前，可点击向导中的检查按钮，检查监听节点上的 TCP 或 UDP 端口。若端口被占用，向导会根据同一份套接字快照提供备选端口；只有手动确认才会更改输入值。
- 链路应用获确认后，面板会显示确认状态。面板暂不验证主路由或 Geo 路由的流量，也不验证订阅下发。
- L2TP 页面可按需查询中继的活动 PPP 会话数。零是正常结果，有活动会话也不能证明流量经过预期出口。

## v1.6.105 · Размер файла в журнале автонастройки / File size in the Auto Setup log

### RU

- В журнале автонастройки число и единица размера файла больше не разрываются при переносе строки в русской, английской и китайской локалях.
- В панель перенесён код защиты записи MAIN для Setup. Защита выключена (OFF), штатная автонастройка не меняется. Исходники агента обновлены, поставляемые бинарные файлы агента остались прежними (1.6.2).

### EN

- The file size and its unit stay together on one line in the Auto Setup log in Russian, English, and Simplified Chinese.
- The panel includes MAIN writer protection code for Setup. Protection is OFF, and regular Auto Setup is unchanged. The agent source was updated, but the shipped agent binaries remain the same (1.6.2).

### zh-CN

- 自动设置日志中的文件大小数值与单位不会因换行而分开，适用于俄语、英语和简体中文。
- 面板加入了 Setup 的 MAIN 写入保护代码。保护保持关闭（OFF），常规自动设置不变。代理源代码已更新，随版本发布的代理二进制文件仍为原来的 1.6.2。

## v1.6.104 · Статус L2TP и размер файла агента / L2TP status and agent file size

### RU

- В карточке установленного релея и на последнем шаге установки L2TP панель показывает два статуса: «Служба: установлена» и «Клиентское подключение: не проверено». Если установка не подтверждена, панель сохраняет её фактический исход.
- Журнал автонастройки в карточке узла и мастере показывает полный размер проверенного файла агента при передаче его из панели. Для загрузки на узле и вложенных установщиков журнал по-прежнему показывает только название стадии.

### EN

- The installed relay card and final L2TP setup step show separate statuses: “Service: installed” and “Client connection: not checked.” If installation was not confirmed, its actual outcome remains visible.
- The node card and wizard show the total size of the verified agent file in the Auto Setup log when the panel transfers it. Downloads on the node and nested installers still show only the stage name.

### zh-CN

- 已安装的中继卡片和 L2TP 安装的最后一步分别显示“服务：已安装”和“客户端连接：未检查”。安装结果未获确认时，面板仍显示实际结果。
- 面板传输已验证的代理文件时，节点卡片和向导中的自动设置日志会显示文件的完整大小。在节点上下载或运行子安装程序时，日志仍只显示阶段名称。

## v1.6.103 · Разбор удержаний Rebuild и удаление цепочки / Rebuild lock recovery and chain removal

### RU

- Администратор может разобрать удержание после сохранения черновика без TLS/REALITY, отмены черновика, удаления узла в транзакции или удаления недоступной связи только из панели. Если исход не доказан или точное снятие блокировки не подтверждено, панель сообщает об этом и не повторяет операцию. Удаление с записью на доступный узел по-прежнему только показывает вид удержания.
- После подтверждённого удаления связи окно проверяет остаток цепочки и предлагает следующий шаг. Перед подтверждением окно сверяет граф нового Preview с остатком цепочки, а перед отправкой DELETE проверяет окно, шаг и сессию. Если Preview пришёл без графа, можно подтвердить один шаг, а затем открыть проверку вручную. При расхождении, отказе или неизвестном исходе проход останавливается. После F5 доступно только наблюдение исходной операции. Окно остаётся тёмным при любой теме системы.
- Фикстура блокировки записи Classic теперь разрешает встроенный модуль `node:crypto`.

### EN

- Panel administrators can resolve a held lock after a draft save without TLS/REALITY, draft cancellation, transactional node deletion, or panel-only removal of an unreachable link. If the outcome or exact lock release cannot be confirmed, the panel reports it without replaying the operation. One-sided removal that writes to a reachable node still shows only the held operation details.
- After an acknowledged link deletion, the window checks the remaining chain and offers the next step. It checks the new Preview graph before asking for consent and verifies the window, step, and session before sending DELETE. With no graph in the Preview, the operator can approve one step, then reopen the check manually. A mismatch, refusal, or unknown outcome stops the sequence. Reload resumes observation of the original operation only. The window stays dark regardless of the system theme.
- The Classic writer lock test fixture now allows the built-in `node:crypto` module.

### zh-CN

- 面板管理员可以处理以下操作留下的锁：不使用 TLS/REALITY 的草稿保存、取消草稿、事务内删除节点，以及仅从面板移除不可达链路。如果无法证实操作结果或确认锁已解除，面板会提示原因，不会重试。涉及写入可达节点的单侧移除仍只显示持锁操作信息。
- 确认删除一条链路后，窗口会检查剩余链路并提供下一步。请求确认前会核对新预览中的链路图，发送 DELETE 前会再次检查窗口、步骤和会话。预览没有链路图时，可以确认当前一步，然后手动重新检查。遇到不一致、拒绝或结果不明时，流程会停止。刷新后只能查看原操作的状态。无论系统主题如何，窗口都保持深色。
- Classic 写入锁测试现在允许加载内置的 `node:crypto` 模块。

## v1.6.102 · Вид и ID удержанной операции Rebuild / Held Rebuild operation details

### RU

- Панель показывает вид и ID удержанной операции Rebuild, если они записаны. По этим данным нельзя снять блокировку или запустить операцию заново. Прежние правила восстановления не изменились.
- Исправлены тесты предварительной проверки удаления узла и завершения Classic с Redis.

### EN

- The panel shows the kind and ID of a held Rebuild operation when they were recorded. These details cannot release the lock or replay the operation. Existing recovery rules are unchanged.
- Fixed tests for the node deletion precheck and Classic shutdown with Redis.

### zh-CN

- 面板会显示已记录的 Rebuild 持锁操作类型和 ID。这些信息不能用来解除锁定或重新执行操作。原有恢复规则保持不变。
- 修正了节点删除预检测试和 Classic 使用 Redis 时的关闭测试。

## v1.6.101 · Администраторы панели / Panel administrators

### RU

- В настройках можно добавлять и удалять администраторов с равными правами и сбрасывать их пароли. Удаление или смена пароля отзывает прежние сессии. После выхода из панели её терминал и потоки событий закрываются.
- Восстановление из локального файла, S3 или загруженного архива сохраняет текущих администраторов, их пароли и 2FA. Новые резервные копии по-прежнему содержат записи администраторов.
- Другой администратор может проверить исход незавершённой операции Add или Drop после смены сессии либо принять незавершённую задачу мастера. Проверка не запускает операцию заново, а передача задачи не повторяет Setup.
- Открытая вкладка 1.6.100 может прочитать точный итог своего обновления. Если перед откатом не удаётся подтвердить очистку старых сессий, панель остаётся на текущей версии. Вход с 2FA, начатый в 1.6.100 и не законченный к моменту обновления, нужно начать заново.

### EN

- Settings lets you add and remove administrators with equal privileges and reset their passwords. Removing an administrator or changing their password revokes earlier sessions. Signing out closes the panel terminal and event streams.
- Restoring from a local file, S3, or an uploaded archive keeps the current administrators, their passwords, and two-factor authentication (2FA). New backups still include administrator records.
- Another administrator can check the outcome of an unfinished Add or Drop after a session change, or take over an unfinished setup wizard task. Checking the outcome does not replay the operation, and taking over does not rerun Setup.
- An open 1.6.100 tab can read the exact outcome of its update. If cleanup of old sessions cannot be confirmed before a rollback, the panel stays on its current version. A 2FA sign-in started in 1.6.100 but not completed before the upgrade must be started again.

### zh-CN

- 可在设置中添加和删除权限相同的管理员，也可以重置其密码。删除管理员或更改密码会撤销此前的会话。退出面板后，终端和事件流会关闭。
- 从本地文件、S3 或上传的归档恢复时，当前管理员、其密码和双重身份验证（2FA）保持不变。新备份仍包含管理员记录。
- 会话变更后，其他管理员可以核实尚未完成的添加或移除操作的结果，也可以接管未完成的设置向导任务。核实结果不会重做操作，接管任务也不会重新运行 Setup。
- 已打开的 1.6.100 标签页可以读取本次更新的确切结果。如果回滚前无法确认旧会话已清理，面板会保留当前版本。在 1.6.100 中开始但升级前尚未完成的双重身份验证登录需要重新开始。

## v1.6.100 · Доставка прав доступа и очистка Classic MAIN / Access updates and Classic MAIN cleanup

### RU

- Панель отправляет изменения прав доступа Xray на затронутые узлы. При обновлении списка пользователей учитываются актуальные назначения, в том числе после удаления группы.
- Sync в режиме Classic удаляет из MAIN устаревшие входы, выходы и правила карточки узла, если панель может подтвердить, что сама их записала. Чужие записи и записи, принадлежность которых не подтверждена, сохраняются.
- Панель отклоняет создание пользователя, если Xray считает его имя совпадающим с существующим без учёта регистра. Существующие имена не меняются.

Ограничение: после назначения учётной записи L2TP отдельного выхода и изменения пользователей Xray может не подняться при перезапуске. Исправление выйдет позже.

### EN

- The panel sends Xray access changes to the affected nodes. User list updates use current assignments, including after a group is deleted.
- In Classic mode, Sync removes obsolete inbounds, outbounds, and rules from MAIN only when the panel can verify that it wrote them from the node settings. Entries written by others or whose ownership cannot be verified are kept.
- The panel rejects new usernames that Xray treats as a case-insensitive match for an existing name. Existing names are unchanged.

Known limitation: after assigning a separate outbound to an L2TP account and changing users, Xray may fail to start on restart. A fix will follow in a later release.

### zh-CN

- 面板将 Xray 访问权限变更发送到受影响的节点。更新用户列表时以当前分配为准，删除用户组后也是如此。
- 在 Classic 模式下，同步仅从 MAIN 中移除面板确认由节点设置写入且已不再使用的入站、出站和规则。其他来源或无法确认归属的条目会保留。
- 如果新用户名与现有用户名在 Xray 中忽略大小写后相同，面板会拒绝创建。现有用户名不会更改。

已知限制：为 L2TP 账户指定独立出站并更改用户后，Xray 可能在重启时无法启动。此问题将在后续版本修复。

## v1.6.99 · Наблюдение за Setup и поиск IPv6 / Setup observation and IPv6 detection

### RU

- При обрыве наблюдения окно Auto Setup сохраняет последний подтверждённый этап и показывает время его подтверждения. Окно сверяет только исходную операцию, не повторяет установку и не снимает блокировку из-за обрыва.
- Detect IPv6 показывает найденные адреса рядом с сохранённым и указывает источник: локальные адреса узла, прочитанные по SSH. Доступность извне не проверяется. Адрес сохраняется только отдельной кнопкой.

### EN

- If observation is interrupted, Auto Setup keeps the last confirmed stage visible and shows when it was confirmed. The panel checks only the original operation. Losing the connection does not repeat Setup or unlock the button.
- Detect IPv6 shows discovered addresses next to the saved address and identifies the source: the node’s local addresses read via SSH. It does not check external reachability or save an address. Saving is a separate action.

### zh-CN

- 观察中断时，自动配置窗口会保留最后确认的阶段，并显示确认时间。面板只查询原操作，不会因连接中断而重新安装或解除按钮锁定。
- IPv6 检测会在已保存地址旁显示找到的地址，并说明来源是通过 SSH 读取的节点本地地址。检测不会检查外部可达性，也不会保存地址，保存需另行操作。

## v1.6.98 · Граф изменений в Preview / Preview topology changes

### RU

- При обычном Apply и добавлении резерва предпросмотр показывает новые связи и отмечает узлы, для которых план предусматривает перезапуск Xray MAIN. Граф появляется, только если сервер подтвердил полный состав.
- Граф показывает затронутые узлы и связи при выводе релея без установленного L2TP и при удалении недоступного релея из панели. Вывод с предварительным снятием L2TP, принудительный вывод и удаление целой цепочки остаются текстовыми. Порядок действий и подтверждения не изменились; агент обновлять не нужно.

### EN

- Standard Apply and reserve addition show new links and mark nodes scheduled for an Xray MAIN restart. The graph appears only when the server can verify the complete topology for the plan.
- The graph shows affected nodes and links when retiring a relay without L2TP installed or removing an unreachable relay from the panel. Retirement that first removes L2TP, forced retirement, and full-chain deletion still use text. The execution order and confirmations are unchanged; no agent update is required.

### zh-CN

- 常规应用和添加备用路径的预览会显示新增链路，并标记计划重启 Xray MAIN 的节点。只有服务器能确认计划涉及的完整拓扑时才显示图示。
- 退役未安装 L2TP 的中继，或从面板移除无法访问的中继时，图示会标记受影响的节点和链路。需要先卸载 L2TP 的退役、强制退役和删除整条级联链仍使用文字说明。执行顺序和确认步骤不变，无需更新代理程序。

## v1.6.97 · Диагностика маршрутов Xray MAIN / Xray MAIN routing diagnostics

### RU

- В штатном режиме Rebuild (`C3_REBUILD_ENABLED=true`) панель предупреждает о расхождении маршрутов с последней подтверждённой записью Xray MAIN. Проверка срабатывает при следующем штатном чтении в охваченном пути. Она не определяет автора изменений, не проверяет трафик и ничего не исправляет. Старые пути L2TP и ручной SSH не подтверждают эталон. Обновление агента не требуется.
- Перезапуск с включённым флагом сохраняет подтверждённый эталон. Запуск с выключенным флагом и восстановление БД сначала сбрасывают его; архивы панели не переносят эти данные. Если откатывались на 1.6.96, выполните [сброс перед возвратом в режим диагностики](docs/development/main-single-writer.md#срок-жизни-эталона-и-возврат-с-1696).

### EN

- In standard Rebuild mode (`C3_REBUILD_ENABLED=true`), the panel warns when Xray MAIN routing differs from the last confirmed write. The check runs on the next existing read in a covered path. It does not identify the writer, test traffic, or repair the configuration. Legacy L2TP paths and manual SSH do not confirm a baseline. No agent update is required.
- Enabled restarts preserve the confirmed baseline. Disabled startup and database restore invalidate it before proceeding; panel backups omit it. If you roll back to 1.6.96, [reset the baseline before returning to enabled mode](docs/development/main-single-writer.md#срок-жизни-эталона-и-возврат-с-1696).

### zh-CN

- 在标准 Rebuild 模式（`C3_REBUILD_ENABLED=true`）下，如果 Xray MAIN 路由与上次确认写入的配置不一致，面板会在受支持的操作下次按原有流程读取 MAIN 时发出警告。此检查不会识别写入者、验证流量或修复配置。旧版 L2TP 流程和手动 SSH 操作不会确认基准。无需更新代理程序。
- 保持启用并重启时，已确认的基准会保留。关闭功能后启动面板或恢复数据库前，都会先使基准失效；面板备份不包含这些数据。如果曾回退到 1.6.96，请[先重置基准，再重新启用](docs/development/main-single-writer.md#срок-жизни-эталона-и-возврат-с-1696)。

## v1.6.96 · Резерв на релейном узле с L2TP / Reserve on a relay with L2TP

### RU

- Релей со своей применённой цепочкой и L2TP в режиме DIRECT/follow-relay можно добавить как резерв IPv4 к другой цепочке и затем снять, сохранив собственную цепочку. IPv6 для такого резерва пока не поддерживается.
- Предпросмотр проверяет старую квитанцию L2TP без записи. После подтверждения панель дополняет её до изменения профилей. Если ответ потерян, панель останавливается до изменения профилей и просит открыть новый предпросмотр.
- Панель читает ранее сохранённые незашифрованные учётные данные без попытки расшифровки. Зашифрованные значения читаются как раньше.
- Если на стороне bridge есть другая связь или сохранённая ссылка на узел либо черновик, после отказа установки L2TP панель предлагает карту вместо предпросмотра связи.
- При сбое чтения состояния Xray через `busctl` панель показывает причину отказа отдельно от недоступности путей.

### EN

- A relay with its own applied cascade and L2TP in DIRECT/follow-relay mode can be added as IPv4 reserve to a separate cascade and withdrawn while retaining its own cascade. IPv6 reserve is not supported for this configuration.
- Preview checks the legacy L2TP receipt without writing it. After confirmation, the panel completes the receipt before changing profiles. If the reply is lost, the panel stops before changing profiles and asks for a new Preview.
- The panel reads legacy plaintext credentials without trying to decrypt them. Encrypted values are read as before.
- After an L2TP installation refusal, the panel offers the map instead of link Preview if the bridge has another link or a stored reference points to either endpoint or the draft.
- If reading Xray state through `busctl` fails, the panel reports that reason separately from unavailable paths.

### zh-CN

- 已应用自身级联且以 DIRECT/follow-relay 模式运行 L2TP 的中继，可作为另一条级联的 IPv4 备用节点；撤下备用节点时保留其自身级联。此配置暂不支持 IPv6 备用。
- 预览只检查旧版 L2TP 凭据，不写入。确认后，面板先补全凭据，再修改配置。若响应丢失，面板会在修改配置前停止，并提示重新预览。
- 面板直接读取旧版明文凭据，不再尝试解密。加密值的读取方式保持不变。
- 如果网桥还有其他链路，或已保存的记录引用任一端节点或草稿，L2TP 安装被拒绝后，面板会提供前往拓扑图的入口，而不是打开链路预览。
- 通过 `busctl` 读取 Xray 状态失败时，面板会单独报告该原因，并与路径不可用区分。

## v1.6.95 · Действия после удаления и отказа L2TP / Follow-up after deletion and L2TP refusal

### RU

- После подтверждённого удаления связи кнопка «Проверить снова» запускает новую проверку без повторного удаления. Обычное удаление получило заголовок «Удаление связи», подтверждённый успех выделен зелёным.
- Если установку L2TP остановила одна точно определённая неприменённая связь, её можно открыть в штатном предпросмотре без применения. Когда связь определить нельзя, остаётся переход на карту.
- Уведомление о ходе установки отличает подтверждённый отказ от неизвестного исхода. При отказе процент не показывается, надпись «Журнал» не разрывается.
- Auto Setup больше не отклоняет настройку узла с уже закреплённой идентификацией, если изменилось лишь время обновления записи. Проверки параметров подключения и идентификации сохранены.

### EN

- After confirmed link removal, Check again runs a fresh check without repeating the deletion. Ordinary removal uses the Link removal title and shows confirmed success in green.
- When L2TP installation is blocked by one positively identified unapplied link, you can open its standard Preview without applying it. If the link cannot be identified, the map remains available.
- The installation progress notice distinguishes a confirmed refusal from an unknown outcome. It hides the percentage on refusal and keeps the Journal label on one line.
- Auto Setup no longer refuses a node with an already pinned identity just because its record timestamp changed. Connection and identity checks are unchanged.

### zh-CN

- 确认链路已删除后，点击“重新检查”可重新核对，不会再次删除。普通删除使用“删除链路”标题，确认成功时显示绿色提示。
- 如果 L2TP 安装因一条能够明确识别的未应用链路而被拒绝，可以打开该链路的标准预览，不会应用配置。无法确定链路时，仍可前往拓扑图。
- 安装进度提示会区分已确认的拒绝和结果未知。确认被拒绝时不显示百分比，“日志”按钮的文字保持在一行。
- 对于已固定身份的节点，仅记录更新时间变化不再导致自动设置被拒绝。连接参数和身份校验保持不变。

## v1.6.94 · Проверка перед удалением / Delete precheck

### RU

- Перед удалением узла или связи панель показывает записанные зависимости, ограничения и сведения о назначениях клиентов. Схема отмечает выбранный объект крестом. Если панель не смогла проверить список целиком, она прямо об этом сообщает.
- Для цепочки панель предлагает порядок просмотра. Каждый шаг открывает штатный предварительный просмотр и требует отдельного подтверждения. Если результат предыдущего шага не подтверждён, панель не предлагает следующий.
- Стили списка узлов и классической карты загружаются до отрисовки страницы, чтобы кнопки не смещались при открытии.

### EN

- Before a node or link is deleted, the panel shows recorded dependencies, restrictions, and client assignments. A cross marks the selected item on the graph. The panel says when it cannot verify the full list.
- For a chain, the panel suggests a review order. Each step opens its existing Preview and requires separate confirmation. If the preceding result is unconfirmed, the next step is not offered.
- Node list and Classic map styles load before the page is rendered to prevent buttons from shifting on open.

### zh-CN

- 删除节点或链路前，面板会显示已记录的依赖、限制和客户端分配信息。拓扑图用叉号标记选中的对象。如果无法核对完整列表，面板会明确提示。
- 对于链路组成的路径，面板会给出预览顺序。每一步都会打开原有的预览，并且需要单独确认。上一步结果未确认时，不会提供下一步。
- 节点列表和经典地图的样式在页面渲染前加载，避免打开页面时按钮移位。

## v1.6.93 · Установка L2TP в одном окне / L2TP installation in one dialog

### RU

- Если у релея ещё нет допуска, в окне установки можно сверить SSH-отпечаток и подтвердить допуск и установку. Панель продолжит только с тем допуском, который только что записала. Чужая конфигурация по-прежнему требует отдельного согласия.
- При потере ответа окно проверяет статус исходной операции без повторной отправки. Установка службы отображается отдельно от проверки клиентской PPP-сессии.

### EN

- If the relay has no grant, the install dialog lets you review its SSH fingerprint and approve the grant and installation. The panel continues only with the grant it just recorded. Existing foreign configuration still requires separate consent.
- If a response is lost, the dialog checks the original operation without resending it. Service installation is shown separately from client PPP session verification.

### zh-CN

- 如果中继尚未获得授权，可以在安装窗口核对 SSH 指纹，并确认授权和安装。面板只会使用本次写入的授权继续安装。处理已有的外部配置仍须单独确认。
- 如果响应丢失，窗口会查询原操作的状态，不会重新提交。服务安装状态与客户端 PPP 会话验证状态分别显示。

## v1.6.92 · Перепроверка снимка и карточки предпросмотра / Snapshot recheck and Preview cards

### RU

- Из карточки узла можно перепроверить снимок всей связанной группы узлов. Панель читает данные по SSH, не меняя профили и не перезапуская службы. Сбои SSH показываются отдельно от обнаруженных расхождений.
- В предпросмотре удаления связи и снятия резерва схема теперь использует карточки узлов в стиле карты — без метрик и без редактирования. Если схему не удаётся показать, остаётся текстовый предпросмотр.

### EN

- The node card can recheck the snapshot of the entire connected component. The panel reads over SSH without changing profiles or restarting services. SSH failures are reported separately from observed mismatches.
- The topology Preview for link removal and reserve withdrawal now uses read-only, map-style node cards without metrics. The text Preview remains available if the graph cannot be displayed.

### zh-CN

- 可在节点卡片中重新核对该节点所在的整个连通分量的快照。面板通过 SSH 读取数据，不修改配置文件，也不重启服务。SSH 连接失败与核对结果不符会分别提示。
- 删除连接或撤下备用路径时，拓扑预览改用地图样式的只读节点卡片，不显示指标。若无法显示拓扑图，仍可查看文字预览。

## v1.6.91 · Обновление узлов / Node updates

### RU

- В Broadcast Terminal можно обновлять Xray и cc-agent на выбранных узлах. Сервер сначала проверяет канареечный узел, затем обновляет остальные по одному. При сбое он проверяет откат и останавливает очередь. F5 возвращает прогресс той же операции.
- После подтверждённого обновления Xray панель сверяет применённые профили. Если их байты не изменились, она обновляет сведения о ядре в снимке; при расхождении показывает причину.
- Клик по связи, карточке узла или строке боковой панели больше не теряется, если данные карты обновляются во время нажатия.
- Версия cc-agent остаётся 1.6.2.

### EN

- Broadcast Terminal can update Xray and cc-agent on selected nodes. The server verifies the canary before updating the remaining nodes one at a time. On failure, it checks the rollback and stops the queue. Reloading the page restores the same operation.
- After a verified Xray update, the panel checks the applied profiles. If their bytes match, it refreshes the core identity in the snapshot; otherwise it shows why the snapshot needs review.
- Clicks on links, node cards, and sidebar rows are no longer lost when map data refreshes mid-click.
- cc-agent remains at 1.6.2.

### zh-CN

- 广播终端支持在选定节点上更新 Xray 和 cc-agent。服务器先验证灰度节点，再逐个更新其余节点。更新失败时会核对回滚结果并停止队列。刷新页面会恢复同一操作的进度。
- Xray 更新确认后，面板会核对已应用的配置文件。字节完全一致时才更新快照中的核心身份信息；若不一致，会显示需要核对的原因。
- 在按下鼠标期间，即使地图数据刷新，点击连接、节点卡片或侧栏条目也不会丢失。
- cc-agent 仍为 1.6.2。

## v1.6.90 · Схема изменений в предпросмотре / Topology in removal Preview

### RU

- Перед удалением связи в цепочке или снятием резерва Preview показывает затронутую часть карты. Красный крест отмечает удаляемую связь, пунктир с крестом обозначает снимаемый резерв, жёлтый цвет отмечает узлы, где изменится профиль.
- Схема строится только по ответу Preview. Текст и порядок подтверждения прежние. Если схему нельзя отобразить, текстовый предпросмотр остаётся доступен.

### EN

- Before removing a link in a chain or withdrawing a reserve, Preview shows the affected part of the topology. A red cross marks a link that will be removed, a dashed crossed link marks reserve withdrawal, and yellow marks nodes whose profiles will change.
- The graph uses only the Preview response. Text and confirmation are unchanged. If the graph cannot be rendered, the text Preview remains available.

### zh-CN

- 删除链路中的连接或撤下备用路径前，预览会显示受影响的拓扑。红色叉号标记将删除的连接，带叉号的虚线标记将撤下的备用路径，黄色标记配置将变更的节点。
- 拓扑图仅使用预览响应。文字说明和确认流程保持不变。如果无法绘制拓扑图，仍可查看文字预览。

## v1.6.88 · Подготовка R2 в окне резерва / Prepare R2 in the reserve dialog

### RU

- Если у свободного R2 нет BRIDGE, окно резерва предлагает подготовить узел до сохранения черновика. Панель показывает возможный рестарт MAIN и ждёт согласия. BRIDGE остаётся неактивным, клиентские входы не меняются.
- После подтверждённой подготовки панель сохраняет выбранный черновик и заново запрашивает предпросмотр резерва. Подключение резерва требует отдельного согласия. При неясном результате подготовка не повторяется и сценарий останавливается.
- Подготовка в окне резерва доступна только для R2 без связей, L2TP-состояния и допусков.

### EN

- When an unused R2 has no BRIDGE profile, the reserve dialog offers to prepare it before saving the draft. The panel warns that MAIN may restart and waits for approval. BRIDGE stays inactive and client inbounds are preserved.
- After confirmed preparation, the panel saves the selected draft and fetches a fresh reserve Preview. Connecting the reserve requires separate approval. An unconfirmed preparation stops the flow without retrying the write.
- The dialog only prepares an R2 with no links, L2TP state, or L2TP grants.

### zh-CN

- 未使用的 R2 缺少 BRIDGE 配置时，备用窗口会在保存草稿前提供准备操作。面板提示 MAIN 可能重启并等待确认。BRIDGE 保持停用，客户端入站不变。
- 确认准备完成后，面板保存选定的草稿并重新预览备用配置。接入备用节点需要单独确认。准备结果无法确认时，流程停止，不会重复写入。
- 备用窗口仅能准备没有连接、L2TP 状态或 L2TP 授权的 R2。

## v1.6.87 · Живой журнал Auto Setup / Live Auto Setup log

### RU

- В карточке узла и мастере видны шкала прогресса и сворачиваемый журнал Auto Setup. События SSH, загрузки и установки, настройки, запуска и проверки поступают в процессе работы. Журнал показывает только фиксированные события, без вывода команд, паролей и токенов.
- После F5 панель читает тот же запуск в той же сессии и не повторяет Setup. Если поток SSE недоступен, панель читает журнал обычным GET. Другая сессия не видит журнал. Панель не показывает 100%, пока результат не подтверждён.

### EN

- The node card and wizard show a progress bar and a collapsible Auto Setup log. SSH, download, install, configuration, startup, and verification events appear while Setup runs. The log contains only predefined events, never command output, passwords, or tokens.
- Reloading reads the same run in the same session without restarting Setup. The panel falls back to a normal GET if the event stream is unavailable. Other sessions cannot read the log. Progress stays below 100% until the result is verified.

### zh-CN

- 节点卡片和向导会显示进度条与可折叠的 Auto Setup 日志。SSH、下载、安装、配置、启动与验证事件会在运行期间实时显示。日志只包含预定义事件，不显示命令输出、密码或令牌。
- 刷新后，同一会话继续读取原任务，不会再次运行 Setup。事件流不可用时，面板改用普通 GET 读取日志。其他会话无法读取。结果未经确认时，进度不会显示为 100%。

## v1.6.86 · Опрос статистики cc-agent / cc-agent statistics polling

### RU

- Панель повторяет GET `/stats` и `/online` один раз на новом соединении, если TCP или TLS подтвердили сбой до отправки HTTP-запроса. Потеря ответа не повод для повтора: `/stats` сбрасывает счётчики при чтении.
- Для каждого узла и каждого из двух запросов первые два неудачных опроса подряд записываются как `warn` с кодом ошибки. С третьего сбоя панель пишет `error`. Успешный опрос обнуляет счётчик сбоев. Обновлять агент не нужно.

### EN

- The panel retries GET `/stats` and `/online` once on a fresh connection only when TCP or TLS confirms failure before the HTTP request was sent. A lost response is not retried: `/stats` resets the counters when read.
- For each node and endpoint, the first two consecutive failed polls log a warning with an error code. The third and subsequent failures log an error. A successful poll resets the streak. No agent update is required.

### zh-CN

- 仅当 TCP 或 TLS 确认 HTTP 请求尚未发出便已失败时，面板才会通过新连接重试一次 GET `/stats` 和 `/online`。响应丢失时不会重试，因为读取 `/stats` 会重置计数器。
- 每个节点的两个接口分别计数。连续前两次轮询失败记为 `warn` 并附上错误码，从第三次起记为 `error`。轮询成功后清零。无需更新代理。

## v1.6.85 · Идентичность узла при Auto Setup / Auto Setup node identity

### RU

- Auto Setup сверяет закреплённый SSH-ключ до аутентификации и `machineId` до записи на узел в каждом сеансе, включая установку cc-agent. Повторный Setup не меняет пару. Для ротации по-прежнему нужно отдельное действие.
- На первом Setup в режиме Rebuild панель предлагает сверить независимый отпечаток или явно довериться первому подключению. Панель записывает только пустую пару и читает её из БД до первой записи на узел. Сохранение карточки без Setup не открывает SSH. Статус и публичный отпечаток видны в карточке, этап «Закрепление идентичности» виден в общем прогрессе Setup.
- В Rebuild мастер по умолчанию предлагает «Настроить в мастере». Оператор отдельно подтверждает SSH-идентичность каждого узла. После F5 прогресс восстанавливается без повторного запуска. После успешной настройки мастер включает карточки, создаёт или переиспользует группу `Celerity Primary Access` и стартового пользователя и показывает ссылку подписки. «Сохранить без установки» оставляет новые карточки выключенными и не запускает Setup.
- В Classic снова доступна форма для своего сервера, но только с действием «Сохранить без установки». Мастер сохраняет новые карточки неактивными, не меняет существующие и не запускает SSH, установку агента или создание стартового доступа. Сохранение требует транзакционного MongoDB с готовым уникальным индексом карточек. Установка и настройка сервера остаются ручными.
- Auto Setup отказывает до SSH, если установка может затронуть применённый профиль каскада. Сообщение показывает имя блокирующей связи, если оно известно: конфигурацию меняют через Preview/Apply связи, полную переустановку выполняют после вывода узла из цепочки. В Classic для Auto Setup нужна общая блокировка записи узлов и каскадов. Явная ротация ключа сохраняет прежний `machineId` и недоступна при действующих зависимостях.

### EN

- Every Auto Setup SSH session, including cc-agent installation, checks the pinned host key before authentication and `machineId` before writing to the node. Running Setup again does not change the pair. Rotation remains an explicit separate action.
- On first Setup in Rebuild mode, enter an independently obtained fingerprint or explicitly trust the first connection. The panel fills only an empty pair and reads it back from the database before writing to the node. Saving a node card without running Setup does not open SSH. The card shows the identity status and public fingerprint, and Setup progress includes an identity step.
- In Rebuild, the wizard defaults to “Set up in the wizard.” Confirm the SSH identity of each node separately. Reloading restores progress without restarting Setup. After successful Setup, the wizard enables the cards, creates or reuses `Celerity Primary Access` and the starter user, and shows the subscription link. “Save without installing” leaves new cards disabled and does not run Setup.
- The Classic self-host form is available again with “Save cards without installing” as its only action. It saves new cards as inactive, leaves existing cards unchanged, and does not open SSH, install an agent, or create starter access. Saving requires MongoDB transaction support and the ready unique card index. Install and configure the server manually.
- Auto Setup refuses before opening SSH if installation could affect an applied cascade profile. The message names the blocking link when available. Use the link's Preview/Apply to change its configuration; remove the node from the chain before reinstalling it. Classic Auto Setup requires the shared node and cascade writer lock. Explicit key rotation preserves the existing `machineId` and is blocked while dependencies are active.

### zh-CN

- Auto Setup 的每个 SSH 会话（包括安装 cc-agent）都会在认证前核对已固定的主机密钥，并在写入节点前核对 `machineId`。再次运行 Setup 不会改动这组标识。轮换仍需单独确认。
- 在 Rebuild 模式下首次运行 Setup 时，可输入从独立渠道获得的指纹，或明确同意信任首次连接。面板仅在两个标识均为空时写入，并在首次写入节点之前从数据库读回确认。仅保存节点卡片不会打开 SSH 连接。卡片显示身份状态和公开指纹，Setup 进度包含身份确认步骤。
- Rebuild 向导默认在向导中配置。操作员须逐个确认节点的 SSH 身份。刷新页面会恢复进度，不会重新执行配置。配置成功后，向导会启用节点卡片，创建或复用 `Celerity Primary Access` 组和初始用户，并显示订阅链接。选择仅保存、不安装时，新卡片保持禁用，且不会启动配置。
- Classic 的本机部署表单已恢复，唯一可用操作为「仅保存，不安装」。新卡片保持停用，已有卡片不变；向导不会连接 SSH、安装代理或创建初始访问权限。保存需要 MongoDB 支持事务，且卡片的唯一索引已建成。请手动安装和配置服务器。
- 如果安装可能影响已应用的级联配置，Auto Setup 会在打开 SSH 连接前拒绝操作。若能确定阻止操作的链路名称，消息会显示该名称。修改配置请使用链路的 Preview/Apply；完整重装前须先将节点移出链路。Classic Auto Setup 要求节点与级联共用的写入锁。显式轮换主机密钥会保留原有的 `machineId`；存在活动依赖时禁止轮换。

## v1.6.84 · Подсказки мастера цепочки / Chain wizard suggestions

### RU

- Мастер предлагает порт на стороне слушателя с учётом транспорта, сохранённых назначений и резервов. Семейства адресов подсказывает по данным карточек без проверки доступности. Выбранный порт и семейство не меняются автоматически. Порядок узлов, роли, основной и Geo-выходы выбирает оператор.
- Ручные поля перенесены в «Дополнительно». Без ручных параметров REALITY мастер использует штатное заполнение при сохранении новой связи и не меняет ключи существующих связей. Сохранение, предпросмотр и подтверждение применения работают как прежде.

### EN

- The wizard suggests a port on the listening node based on the transport, saved assignments, and reserve links. It lists address families based on saved node cards without checking reachability. Chosen ports and address families are not changed automatically. Operators still choose node order, roles, the default exit, and Geo exits.
- Manual fields are under Advanced. With no REALITY overrides, the existing Save flow fills in the settings for a new link without changing keys on existing links. Save, Preview, and Apply confirmation are unchanged.

### zh-CN

- 向导根据传输协议、已保存的端口分配和备用链路，为实际监听节点建议端口。地址族提示仅基于节点卡片中的记录，不检测连通性。已选的端口和地址族不会被自动更改。节点顺序、角色、默认出口和 Geo 出口仍由操作员选择。
- 手动字段移至「高级」。未填写 REALITY 参数时，新链路在保存时沿用原有的参数填充流程，不更改现有链路的密钥。保存、预览和应用确认流程保持不变。

## v1.6.83 · Подсказки Rebuild и статус Auto Setup / Rebuild guidance and Auto Setup status

### RU

- При отказе Rebuild по узлу предпросмотр предлагает перейти к связи, только если она однозначно определена. Если профили совпадают и менять маршруты не нужно, панель показывает «Нет изменений» без подтверждения и Apply. При неподтверждённой области изменений панель показывает конкретную причину, если смогла её установить. При неизвестном исходе можно проверить статус по ID исходной операции без её повтора.
- Auto Setup сохраняет ID запуска и узел до отправки запроса. После F5 та же вкладка читает журнал этого запуска для той же карточки и сессии. Ошибка чтения не заменяет подтверждённый статус, а обновление страницы не запускает установку повторно.

### EN

- When Rebuild refuses a node selection, Preview offers to open the link only if it can identify a single match. If the profiles match and no route changes are needed, the panel shows “No changes” without confirmation or Apply. When the change scope cannot be proved, the panel shows the specific reason if it can verify one. An unknown outcome can be checked by the original operation ID without replaying it.
- Auto Setup saves the run ID and node before sending the request. After a reload, the same tab reads that run's journal for the same node card and session. A failed read does not replace a confirmed status, and reloading does not start Setup again.

### zh-CN

- 按节点执行 Rebuild 被拒绝时，仅在能唯一确定关联链路的情况下，预览才提供跳转入口。如果配置一致且无需更改路由，面板显示「无变更」，无需确认，也不会提供应用操作。无法验证变更范围时，面板会显示已确认的具体原因。结果未知时，可以按原操作 ID 查询状态，不会重复执行。
- Auto Setup 在发送请求前保存任务 ID 和节点。刷新后，同一标签页仅在原节点页面和原会话中查询该任务的日志。读取失败不会覆盖已确认的状态，刷新也不会重新开始安装。

## v1.6.82 · Автоматический снимок профилей / Automatic applied-profile snapshot

### RU

- Сохранение и предпросмотр резерва перечисляют узлы, чью идентичность нужно закрепить. Если профили на узлах расходятся с применёнными или захвату мешают карты учётных записей либо их выходы, панель объясняет причину отказа.
- Если идентичность всех узлов закреплена, а снимка нет, сохранение резерва и поддерживаемый предпросмотр сначала показывают стадию «Снимок применённых профилей». Панель дважды читает отпечатки профилей, сверяет их с применённой конфигурацией, сохраняет подтверждённый снимок в БД и продолжает исходную операцию. На узлы захват ничего не записывает. Существующий снимок не пересоздаётся.

### EN

- Reserve Save and Preview identify nodes whose identities need to be pinned. The panel explains when capture is blocked by live profile drift, account maps or account exits.
- If all node identities are pinned and no snapshot exists, reserve Save and supported Preview operations first show the Applied-profile snapshot stage. The panel reads the profile fingerprints twice, checks them against the applied configuration, saves the verified snapshot to the database, and continues the original operation. Capture makes no writes to nodes and does not recreate an existing snapshot.

### zh-CN

- 保存和预览备用中继时，会列出尚未固定身份的节点。如果节点上的配置与已应用配置不一致，或账号映射、账号出口阻止捕获，面板会说明拒绝原因。
- 所有节点的身份均已固定且没有快照时，保存备用中继和支持的预览会先显示「已应用配置快照」阶段。面板两次读取配置指纹，与已应用配置核对，将验证过的快照保存到数据库后继续原操作。捕获不会写入节点，也不会重新创建已有快照。

## v1.6.81 · Ход обслуживания / Maintenance progress

### RU

- Общий виджет показывает стадии проверки и установки обновлений. С совместимым апдейтером та же вкладка после F5 и пересоздания панели продолжает чтение по ID исходного запуска без повторной отправки.
- Видны стадии создания, загрузки и восстановления резервных копий. Статус восстановления хранится вне заменяемой базы.
- Миграция Marzban, мастер первого запуска и массовые операции показывают ход работы. Процент опирается на завершённую работу с известным объёмом. При ошибке или откате шкала не доходит до 100%.

### EN

- The shared widget shows update check and installation stages. With a compatible updater, the same tab resumes the original run by ID after reload and backend recreation without resubmitting it.
- Backups, uploads and restores show their current stage. Restore status is kept outside the database being replaced.
- Marzban migration, first-run setup and bulk actions show progress. Percentages use completed work with a known total. Failures and rollbacks never show 100%.

### zh-CN

- 共用组件显示更新检查和安装阶段。刷新页面或重建后端后，原标签页会通过兼容的更新服务按原任务 ID 继续查询，不会重新提交。
- 显示备份、上传和恢复阶段。恢复状态保存在被替换的数据库之外。
- 显示 Marzban 迁移、首次设置和批量操作的进度。仅在已知工作总量时显示已完成百分比，失败或回滚不会达到 100%。

## v1.6.80 · Ход операций панели / Panel operation progress

### RU

- Цепочка сохраняет черновик, проходит предпросмотр и ждёт подтверждения в одном виджете. После подтверждения там видны применение и существующие проверки путей и трафика.
- Виджет показывает реальные стадии пересборки, резерва, двойного канала, удаления и настройки узла. Процент меняется после завершения взвешенных шагов. Если число шагов неизвестно, видна только стадия.
- Установка L2TP показывает номер шага и после обновления страницы продолжает опрос без повторного запуска. Для снятия, отмены и восстановления виден ход операции. Для аккаунтов, допуска и вывода релея из эксплуатации видны стадии.

### EN

- One widget follows a chain draft through Preview, confirmation, Apply and the existing path and traffic checks.
- Rebuild, reserve, dual-path, deletion and node setup show real stages. Progress advances only as weighted steps complete; operations without a known plan show stages without percentages.
- L2TP installation shows step numbers and resumes polling after reload without another submission. Removal, cancellation and recovery show progress; account, admission and retirement actions show their current stage.

## v1.6.79 · Снятие резерва после обновления Xray / Reserve removal after an Xray update

### RU

- Старый резерв можно снять после обновления Xray портала, если пересборка даёт те же байты профилей и настройки REALITY совместимы с новой версией.

### EN

- Legacy reserves can be removed after a portal Xray update if recomposition produces identical profile bytes and the REALITY settings are compatible with the new version.

## v1.6.78 · Совместимость контроллера путей / Path controller compatibility

### RU

- Панель снова читает состояние контроллеров путей, установленных предыдущими версиями, включая 1.6.62. Переустанавливать контроллеры на узлах не нужно.

### EN

- The panel can read the status of path controllers installed by earlier releases, including 1.6.62, without reinstalling them on nodes.

## v1.6.77 · Резервный релей для развилки портала / Backup relay for a two-exit portal

### RU

- Для развилки с выходом по умолчанию и выходом по геоправилам можно выбрать резервный релей (R2) на весь портал. Если пропадает связь между порталом и основным релеем (R1) или между R1 и любым из выходов (A или B), весь трафик портала переключается на R2. Возврат на R1 происходит только после восстановления всех трёх связей. В TEST B перерыв при переключении составлял около 5 с, а от восстановления связи до возврата проходило около 17 с.
- Чтобы включить резерв, нажмите «Применить» на карточке R2. Затем выберите R2 как резерв для развилки, сохраните выбор, откройте предпросмотр (Preview) и примените изменения (Apply). Чтобы снять резерв, выберите «Без резерва», сохраните выбор и примените снятие через предпросмотр (Remove).
- Для совместимой развилки резерв можно выбрать в мастере или позже на карте. Сначала примените основную цепочку, затем отдельно примените резерв.
- L2TP остаётся на R1 и при переключении не переносится на R2. На портал можно назначить только один резервный релей.
- В карточке релея без связей и состояния L2TP можно подготовить BRIDGE для резерва без флага `C3_REBUILD_REMOVE_UNREACHABLE`. Служба `xray-bridge` не запускается.

### EN

- A portal with a default exit and an exit selected by geo rules can use a backup relay (R2) for all its traffic. If the link from the portal to the primary relay (R1) or either link from R1 to exit A or B goes down, all portal traffic switches to R2. Traffic returns to R1 only after all three links recover. In TEST B, the switch interrupted traffic for about 5 seconds. Traffic returned about 17 seconds after the link was restored.
- To enable the backup, click **Apply** on R2’s card. Then select R2 as the backup for the fork, save your choice, open **Preview**, and click **Apply**. To remove the backup, select **No reserve**, save your choice, and apply the removal from **Preview** (Remove).
- For a supported fork, select a backup relay in the wizard or later on the map. Apply the primary chain first, then apply the backup separately.
- L2TP stays on R1 and does not move to R2 during failover. Each portal can have only one backup relay.
- Apply on the card of an unlinked relay without L2TP state can prepare BRIDGE for reserve use without `C3_REBUILD_REMOVE_UNREACHABLE`. It does not start `xray-bridge`.

## v1.6.76 — Компактная страница L2TP / Compact L2TP page

### RU

- На странице L2TP длинные пояснения к установке (про профиль Xray и пакеты Debian 13) и к проверке установки убраны из строки релея под значок ⓘ рядом с кнопками. На компьютере текст показывается при наведении, на телефоне — по нажатию. Окно не обрезается таблицей. Повторное нажатие или нажатие вне окна закрывает его.
- На телефоне таблицы релеев и учётных записей L2TP больше не скрываются общей мобильной вёрсткой и прокручиваются по горизонтали.

### EN

- On the L2TP page, the long installation notes (Xray profile, Debian 13 packages) and the install-recovery note moved from the relay row into an ⓘ icon next to the buttons. They show on hover on desktop and on tap on phones. The table no longer clips the popup. Tapping again or anywhere outside closes it.
- On phones, the relay and L2TP account tables are no longer hidden by the global mobile layout and scroll horizontally.

## v1.6.75 · Мастер цепочек Rebuild / Rebuild chain builder

### RU

- На современной карте Rebuild рядом с «Добавить связь» появилась кнопка «Построить цепочку». Выберите портал, последовательность релеев и один или несколько шлюзов. Для каждой связи можно выбрать свой транспорт и семейство IP. На развилке задайте шлюз по умолчанию и правила GeoSite, GeoIP или доменов для остальных шлюзов.
- Панель сохраняет черновики всей цепочки одной транзакцией и открывает один штатный предпросмотр. При явной отмене предпросмотра панель удаляет весь набор черновиков, если он не менялся и не передавался на Apply. Кнопка «Добавить связь» работает по-прежнему.
- Для совместимой цепочки с одним релеем и одним шлюзом из мастера можно перейти к штатному добавлению резерва после применения основной цепочки. При выборе нескольких шлюзов поле резерва отключается, а API отклоняет выбор резерва с кодом `REBUILD_CHAIN_DRAFT_RESERVE_MULTIPLE_GATEWAYS`.

### EN

- The modern Rebuild map adds **Build chain** next to **Add link**. Select a portal, an ordered list of relays, and one or more gateways. Each link can have its own transport and IP family. At a fork, choose a default gateway and set GeoSite, GeoIP, or domain rules for the other gateways.
- The panel saves all link drafts in one transaction and opens a single standard Preview. Explicitly cancelling Preview removes the entire batch if it has not changed or been admitted to Apply. **Add link** still works as before.
- For a supported chain with one relay and one gateway, the wizard can open the standard reserve workflow after the primary chain is applied. Selecting multiple gateways disables the reserve field, and the API rejects reserve selection with `REBUILD_CHAIN_DRAFT_RESERVE_MULTIPLE_GATEWAYS`.

## v1.6.74 — Автоимя связей / Automatic link names

### RU

- В Rebuild название связи стало необязательным. Если оставить поле пустым при сохранении или применении, панель назовёт связь по её узлам: «Портал США - rl02». Заполненное название сохраняется как есть, без пробелов по краям. Если стереть название у существующей связи, оно тоже сформируется заново. Новая карта сразу подставляет имя в том же формате.

### EN

- In Rebuild the link name is now optional. A blank name on Save or Apply becomes "Source - Target", for example "Портал США - rl02". A name you enter is kept as is, trimmed. Clearing the name of an existing link regenerates it. The modern map prefills the name in the same format.

## v1.6.73 · Geo-базы HAPP и зависимости / HAPP geo files and dependencies

### RU

- В общей и iOS-вкладке маршрутизации HAPP можно задать HTTPS-адреса GeoIP и Geosite и включить обрезку баз по используемым тегам. При изменении этих настроек подписка выдаёт новую версию профиля.
- Обновлены Multer до 2.5.0, Mongoose, Axios, Compression, Zod и AWS SDK для S3. Обновлён gRPC и его зависимости в cc-agent 1.6.2.
- В обоих Compose-файлах Docker хранит до трёх JSON-журналов по 10 МБ на контейнер. При обновлении из исходников sidecar читает новый Compose и пересоздаёт `backend`. Чтобы применить лимит к остальным сервисам, после обновления выполните в каталоге установки `docker compose -f docker-compose.yml up -d`. При установке с Docker Hub сначала обновите `docker-compose.hub.yml` до версии релиза, сохранив свои настройки, затем выполните `docker compose -f docker-compose.hub.yml up -d`. Сервисы с изменившейся конфигурацией будут кратковременно перезапущены.

### EN

- The default and iOS HAPP routing profiles each support HTTPS GeoIP and Geosite URLs and an option to trim geo files to the tags used in the profile. Changing these settings updates the profile version in the subscription.
- Updated Multer to 2.5.0, along with Mongoose, Axios, Compression, Zod and the AWS SDK for S3. cc-agent 1.6.2 updates gRPC and its dependencies.
- Both Compose files configure Docker to keep up to three 10 MB JSON logs per container. For source installs, the sidecar reads the updated Compose file and recreates `backend`. Apply rotation to the remaining services after the update by running `docker compose -f docker-compose.yml up -d` from the installation directory. For Docker Hub installs, first update `docker-compose.hub.yml` to the release version while preserving local settings, then run `docker compose -f docker-compose.hub.yml up -d`. Services with configuration changes will briefly restart.

## v1.6.72 — HAPP No Limit на iOS / HAPP No Limit on iOS

### RU

- В настройках HAPP добавлен переключатель «Снять лимит памяти на iOS (бета)». Когда он включён, подписка для HAPP на iPhone и iPad передаёт `no-limit-enabled: 1`. Это повышает лимит памяти xray-core, если туннель падает с ошибкой «превышен лимит 50 МБ». Android, ПК и другие клиенты заголовок не получают. Нужен Provider ID. По умолчанию переключатель выключен.

### EN

- HAPP settings gain a "Lift iOS memory limit (beta)" toggle. When enabled, the subscription sends `no-limit-enabled: 1` to HAPP on iPhone and iPad only, raising the xray-core memory limit when the tunnel fails with "50 MB limit exceeded". Android, desktop and other clients never receive the header. Requires a Provider ID. Off by default.

## v1.6.71 — Резерв на Xray 26.3.27 / Reserve on Xray 26.3.27

### RU

- Для общего портала на Xray 26.3.27 Preview предлагает перезапуск MAIN с ожидаемым перерывом до 7 секунд для обеих цепочек. Add и Remove требуют отдельного подтверждения, привязанного к текущему Preview. При Add контроллер запускается после проверки восстановившегося основного маршрута.
- На квалифицированной сборке 26.11.9 сохраняется горячий режим. Способ применения определяется по SHA-256 работающего Xray. При неподдерживаемой сборке Preview сообщает версию ядра.

### EN

- On a shared portal running Xray 26.3.27, Preview offers a MAIN restart with an estimated interruption of up to 7 seconds for both chains. Add and Remove require separate confirmation tied to the current Preview. Add starts the controller once the primary path has recovered and passed its health check.
- The qualified 26.11.9 build retains live activation. The running Xray executable's SHA-256 selects the activation mode. Preview reports the core version when the build is unsupported.

## v1.6.70 — Резерв рядом с L2TP / Reserve alongside L2TP

### RU

- Добавление и снятие резерва сохраняют MAIN соседнего релея с установленным L2TP в режиме `follow-relay`. Проверка воспроизводит исходный профиль по сохранённому SHA-256, даже если новая карточка резерва расширяет список адресов компоненты.
- Предпросмотр объясняет, когда нужно снять L2TP-допуск или подготовить резервный узел кнопкой «Применить» на его карточке.

### EN

- Adding or removing a reserve preserves the neighboring relay's MAIN with L2TP installed in `follow-relay` mode. The check reproduces the original profile against its recorded SHA-256 even when the new reserve card expands the component's address list.
- Preview tells the operator when to revoke an L2TP grant or prepare the reserve node using Apply on its card.

## v1.6.69 — Резерв для REALITY и TLS / Reserve for REALITY and TLS

### RU

- Резерв релея поддерживает REALITY и TLS на якоре и основном выходе. Добавление и снятие резерва сохраняют настройки транспорта основных связей.
- Для двух резервных связей используется `security: none` с шифрованием `vless-enc`.

### EN

- Relay reserve supports REALITY and TLS on the anchor and primary exit. Adding and removing a reserve preserves the primary links' transport settings.
- Both reserve links use `security: none` with `vless-enc` encryption.

## v1.6.68 — Статус двойного канала / Dual-stack link status

### RU

- Список и карта связей показывают активное семейство IPv6 или IPv4. При подтверждённом отказе обоих каналов отображается статус «Не в сети».
- Фоновый опрос контроллера пропускает узлы с занятой блокировкой и освобождает SSH-сессию до начала Apply.
- Предпросмотр резерва допускает карточки вне цепочки без `machineId`, если их адреса и DNS-записи A/AAAA не совпадают с адресами цепочки. Совпадение идентификатора хоста, адреса или невозможность разрешить имя блокируют операцию.

### EN

- The link list and map show the active IPv6 or IPv4 path. A link shows Offline when both paths are confirmed down.
- Scheduled controller reads skip locked nodes and close their SSH sessions before Apply starts.
- Reserve Preview accepts cards outside the chain without a `machineId` when their addresses and DNS A/AAAA records do not overlap with the chain. A matching host identity, a matching address, or an unresolved hostname blocks the operation.

## v1.6.67 — Резерв закреплённого входа / Pinned inbound reserve

### RU

- Резерв можно добавить к цепочке закреплённого дополнительного входа, когда основной вход портала использует отдельный маршрут.
- Внутренний журнал операции сохраняет код и этап первого сбоя активации резерва.

### EN

- A pinned extra inbound can use a reserve relay when the primary portal inbound follows a separate route.
- The internal operation journal records the code and stage of the first reserve activation failure.

## v1.6.66 — Резерв для двойного канала / Reserve relay for a dual-stack path

### RU

- К применённой цепочке с IPv6 и IPv4 на выходе основного релея можно добавить резерв. Резерв использует одно семейство IP на каждом плече. Preview проверяет IPv6 TCP перед применением. Проверка основного маршрута следует за выбором семейства на основном реле, а закреплённый дополнительный вход переключается вместе с основным.
- Если портал обслуживает ещё одну обычную цепочку, правила резерва меняются без перезапуска MAIN. Preview проверяет, что запущенный Xray поддерживает проверенный способ горячего обновления правил.

### EN

- A settled chain with an IPv6 and IPv4 primary relay exit can accept a reserve relay. Each reserve leg uses one IP family. Preview checks IPv6 TCP before applying changes. The primary probe follows the primary relay's selected IP family, and pinned extra inbounds follow the same reserve selection.
- When a portal also serves another ordinary chain, reserve changes update MAIN routing without a restart. Preview checks that the running Xray build supports the qualified live reload.

## v1.6.65 — Окно удаления релея по центру / Centered relay removal dialog

### RU

- Окно «Удалить реле» на странице узлов и окна допуска и очистки на странице L2TP открываются по центру экрана, с отступами внутри и затемнением фона. Раньше общий сброс отступов прижимал их к левому верхнему углу.

### EN

- The "Delete relay" dialog on the nodes page and the admission and cleanup dialogs on the L2TP page open centered, with inner padding and a dimmed backdrop. The global margin reset previously pinned them to the top-left corner.

## v1.6.64 — Резервный релей / Relay standby

### RU

- Для отдельной цепочки Rebuild можно выбрать один резервный релей в карточке основного. На карте резерв помечается `R`. Оба маршрута ведут к одному шлюзу. Портал проверяет каждый маршрут до шлюза, переключает новые соединения вместе с закреплёнными дополнительными входами и возвращает основной маршрут после устойчивого восстановления.
- Добавление и снятие резерва требуют подтверждённого снимка цепочки. При общей службе Xray с соседней цепочкой Preview отклоняет операцию с `REBUILD_SHORT_LINK_SCOPE_UNPROVED`. Перезапуск во время Apply может прервать соединения выбранной цепочки.

### EN

- A dedicated Rebuild chain can use one standby relay, selected on the primary relay's card and marked `R` on the map. Both routes reach the same gateway. The portal checks both routes end to end, switches new connections including pinned extra inbounds, and returns to the primary route after sustained recovery.
- Adding or removing a standby requires a verified chain snapshot. Preview refuses with `REBUILD_SHORT_LINK_SCOPE_UNPROVED` when another chain shares the Xray service. Apply can interrupt connections on the selected chain during restart.

## v1.6.63 — Окно путей связи в стиле панели / Link path editor in the panel style

### RU

- Окно «Изменить пути связи» в карточке узла теперь открывается как обычное модальное окно панели: по центру, с затемнением фона, в тёмной теме. Поля выровнены, флажок двойного режима оформлен в цветах панели, кнопки «Закрыть» и «Сохранить» — внизу справа. Поле задержки возврата показывается только в двойном режиме. Логика сохранения не изменилась.

### EN

- The "Edit link paths" window on the node card now opens as a regular panel modal: centred, with a dimmed backdrop and the dark theme. Fields are aligned, the dual-mode checkbox uses the panel colours, and Close and Save sit at the bottom right. The return-delay field appears only in dual mode. Saving behaviour is unchanged.

## v1.6.62 — Служба Xray от пользователя xray / Xray unit running as the xray user

### RU

- Правка связи на закреплённом пути (`dualStack`, IPv4 ↔ IPv6, порт, REALITY) теперь проходит и на узлах, где служба Xray запущена от пользователя `xray`, как её ставит официальный установщик Xray. Раньше Preview отказывал с `REBUILD_ORDINARY_SCOPED_WINDOW_READINESS`. Служба от `root` или другого пользователя по-прежнему отклоняется.

### EN

- Scoped link edits on a pinned path (`dualStack`, IPv4 ↔ IPv6, port, REALITY) now work on nodes whose Xray unit runs as the `xray` user created by the official Xray installer. Preview previously refused with `REBUILD_ORDINARY_SCOPED_WINDOW_READINESS`. Units running as `root` or any other user are still refused.

## v1.6.61 — Быстрый Preview/Apply и правки отдельных цепочек / Faster Preview/Apply and scoped link edits

### RU

- При смене выхода дополнительного входа на стенде из пяти узлов Preview занимает около 21 с вместо 130 с, Apply — около 67 с вместо 340 с. Панель один раз проверяет идентичность каждого узла по SSH, читает данные параллельно, повторно использует результат проверки маршрута из Preview и кэширует проверочную программу.
- На закреплённом пути дополнительного входа можно включать и отключать `dualStack`, менять семейство IPv4 ↔ IPv6, порт туннеля и параметры REALITY без отключения входа. Apply перезапускает Xray на двух концах связи. На стенде окно сбоев составило около 3 с.
- После сохранения снимка применённых профилей Rebuild проверяет на узлах только изменяемую цепочку. Профили соседних цепочек сверяются со снимком в БД без обращения к их узлам и чтения их L2TP-состояния. Первый Apply без снимка проверяет всю компоненту и сохраняет снимок. Его можно подготовить заранее через `POST /api/cascade/rebuild/applied-profile-snapshot`.
- Если Rebuild не удаётся подтвердить снимок, операция отклоняется с кодом `REBUILD_SHORT_LINK_SCOPE_UNPROVED`.

### EN

- Switching an extra inbound's exit on a five-node test setup takes about 21 s in Preview, down from 130 s, and about 67 s in Apply, down from 340 s. The panel checks each node's identity over SSH once, reads in parallel, reuses the route proof from Preview and caches the verification program.
- On an extra inbound's pinned path, you can toggle `dualStack`, switch between IPv4 and IPv6, and change the tunnel port or REALITY settings without disabling the inbound. Apply restarts Xray at both ends of the link. The measured outage window was about 3 s.
- Once an applied-profile snapshot is saved, Rebuild runs live checks only on the changed chain. It checks neighboring profiles against the database snapshot without contacting their nodes or reading their L2TP state. The first Apply without a snapshot checks the whole connected component and saves one. You can prepare it in advance with `POST /api/cascade/rebuild/applied-profile-snapshot`.
- If Rebuild cannot verify the snapshot, it refuses the operation with `REBUILD_SHORT_LINK_SCOPE_UNPROVED`.

## v1.6.60 — Резервирование пути и измерения Rebuild / Dual paths and Rebuild timings

### RU

- В Rebuild у связи можно включить два TCP-туннеля. Приоритет у IPv6, резервный IPv4 остаётся подключённым. Локальная служба на узле-источнике выбирает путь через API Xray. Для возврата нужно непрерывное восстановление IPv6 в течение 10 секунд, задержка настраивается от 3 до 300 секунд. При обрыве установленные соединения могут потребовать переподключения.
- Preview проверяет оба направления набора по семействам IP и показывает действие со службой. При недоступности одного семейства остаётся предупреждение. Если недоступны оба, Apply заблокирован. Отключение двойного режима с Apply убирает службу с узла после удаления его последней группы. В карточке доступны результаты проб и время переключения.
- В журнале операций появились длительности этапов Preview и Apply и счётчики SSH по узлам. Существующие односемейные связи сохраняют свои настройки. Изменения Xray и cc-agent не требуются.

### EN

- Rebuild can keep an IPv4 tunnel ready alongside the preferred IPv6 tunnel. A local controller selects the active path through the stock Xray API. IPv6 must stay healthy for 10 seconds before failback, configurable from 3 to 300 seconds. Established connections may need to reconnect after an outage.
- Preview checks both TCP families and lists controller changes. One unreachable family produces a warning. Both unreachable families block Apply. Applying single-family mode removes the service after the last group on the source is removed. Link details include path health and switch time.
- Preview and Apply record step timings and per-node SSH counters in the operation journal. Existing single-family links keep their settings. No changes to Xray or cc-agent are required.

## v1.6.59 — Подписки REALITY и смена семейства IP / REALITY subscriptions and IP family changes

### RU

- Для новых основных и дополнительных входов REALITY на портале по умолчанию доступен пул `chrome`, `firefox`, `safari`. Можно выбрать один отпечаток. У существующих входов выбор сохраняется. Для изменения проверьте список входов в Preview, подтвердите клиентские изменения в Apply и попросите затронутых пользователей обновить подписку.
- Карточка и Preview предупреждают о несовместимости `random` с Xray 26.11 и новее. Перед публикацией панель проверяет все элементы активного пула. Межузловые отпечатки остаются прежними.
- Для последней обратной TCP-связи от реле к шлюзу можно сменить IPv4 ↔ IPv6 без снятия привязки дополнительного входа. Сохраните только семейство и подтвердите Preview/Apply. При переходе на IPv6 панель проверяет TCP от шлюза к реле. Перезапускаются MAIN реле и BRIDGE шлюза. Действующий `cc-agent` реле кратковременно останавливается. Во время переключения соединения могут прерваться. Маршрут и настройки подписки сохраняются.
- Если панель не смогла прочитать `machine-id` по SSH, она сообщает об ошибке чтения. Для несовпадения идентификаторов есть отдельное сообщение. Журнал содержит ID узла, этап проверки и причину отказа.

### EN

- New primary and extra portal REALITY inbounds default to `chrome`, `firefox`, `safari`. A single fingerprint remains available. Existing choices are preserved until confirmed. Review the affected inbounds in Preview, confirm client changes in Apply and ask affected users to refresh their subscription.
- The form and Preview warn about `random` on Xray 26.11 and later. The panel checks every active pool entry before publication. Inter-node choices are preserved.
- Change the IP family of the final reverse TCP link from a relay to a gateway while keeping an extra inbound pinned. Save the family change alone and use Preview/Apply. IPv6 admission tests gateway-to-relay TCP. Relay MAIN and gateway BRIDGE restart. An active relay `cc-agent` stops briefly. Connections may drop during the switch. The route and subscriber settings are preserved.
- The panel distinguishes a failed `machine-id` read over SSH from an identity mismatch. The log records the node ID, check stage and failure reason.

## v1.6.58 — Выходы Rebuild в подписках и IPv6 / Rebuild subscription exits and IPv6

### RU

- В карточке портала Rebuild можно настроить общую запись основного входа, отдельные записи прямых обратных выходов или оба вида. Отдельная запись показывает флаг своего шлюза. Если он пуст, используется флаг портала. Сохранение создаёт черновик. Публикация и возврат исходной маршрутизации требуют свежего предпросмотра и подтверждения Apply. Дополнительный вход сохраняет собственную запись и может использовать свой выход через релей. [Инструкция оператора](docs/rebuild-subscription-exits.ru.md)
- В карточке узла можно сохранить глобальный IPv6 для туннелей, а на карте выбрать семейство для отдельной связи. По умолчанию используется IPv4. Предпросмотр и Apply проверяют TCP/IPv6 между концами на порту туннеля. mKCP использует IPv4.
- ACL поддерживает запреты по порту назначения и BitTorrent на клиентских входах. Эти правила оставляют API и межузловые туннели вне области действия. Выходной шлюз блокирует `geoip:private` перед выпуском трафика.

### EN

- A Rebuild portal can publish a shared entry for its primary inbound, individual entries for selected direct reverse exits, or both. Each exit entry displays its gateway flag and falls back to the portal flag. Saving records a draft. Publishing and restoring the original routing require a fresh Preview and confirmed Apply. An extra inbound retains its own entry and can use a separate relay exit. [Operator guide in Russian](docs/rebuild-subscription-exits.ru.md)
- A node card can store a global IPv6 address for tunnels, and the network map can set the family per link. IPv4 remains the default. Preview and Apply check TCP over IPv6 between the endpoints on the tunnel port. mKCP uses IPv4.
- ACLs support destination port and BitTorrent restrictions on subscriber inbounds. These rules leave API and inter-node tunnels outside their scope. Exit gateways block `geoip:private` before forwarding traffic.

## v1.6.57.2 — Флаг дополнительного входа / Extra inbound flag

### RU

- Флаг дополнительного входа в подписке берётся автоматически из карточки шлюза, через который этот вход выходит в интернет. Учитывается только применённый выход: через релей (подтверждённый путь до шлюза) или прямая связь портала. Если выход по умолчанию, выбор ещё не применён или у шлюза нет флага, остаётся флаг узла. После смены выхода и применения флаг меняется сам.
- В карточке дополнительного входа появилось необязательное поле «Флаг». Если оно заполнено, используется этот флаг вместо флага шлюза. Изменение флага показывается в предпросмотре как изменение для клиентов и публикуется после подтверждения.

### EN

- An extra inbound's subscription flag is taken automatically from the gateway its traffic exits through. Only an applied exit counts: a relay exit with a confirmed path to the gateway, or a direct portal link. With the default exit, an unapplied choice or a gateway without a flag, the node flag stays. After switching and applying the exit the flag follows.
- Extra inbounds get an optional "Flag" field that overrides the gateway flag. Changing it is shown in Preview as a client change and is published after confirmation.

## v1.6.57.1 — Проверка маршрута только на затронутых узлах / Route check only on affected nodes

### RU

- Выбор выхода дополнительного входа через релей больше не упирается в узлы, которые эта операция не меняет. Раньше Preview запускал проверку маршрутов Xray на каждом узле всей связанной сети портала, включая выход по умолчанию через другой релей. На медленном узле передача проверочной программы (4,5 МБ) не укладывалась в 30 секунд, и Preview отказывал с `PATH_EXEC timeout` на узле вне нового пути.
- Теперь проверка маршрутов запускается только на узлах, у которых ожидаемое состояние меняется между фазами или есть проверяемые маршруты. Остальные узлы по-прежнему проходят полные проверки целостности до и после: хеши и поколения конфигураций, процессы Xray, слушатели и блокировка.
- Пример: «Портал США → rl02 → Шлюз Латвия старая» больше не проверяет маршруты на «США 62yun.ru» и на самом шлюзе.

### EN

- Choosing a relay exit for an extra inbound is no longer blocked by nodes the operation does not change. Preview used to run the Xray route proof on every node of the portal's connected network, including the default exit through another relay. On a slow node the 4.5 MB proof upload did not fit into 30 seconds and Preview refused with `PATH_EXEC timeout` on a node outside the new path.
- The route proof now runs only on nodes whose expected state changes between phases or that carry route assertions. All other nodes keep the full before/after integrity checks: config hashes and generations, Xray processes, listeners and the lock.

## v1.6.57 — Выходы дополнительных входов и ключи SSH / Extra inbound routes and SSH host keys

### RU

- При удалении связи Rebuild перечисляет дополнительные входы, которые вернутся на маршрут по умолчанию. Если вход уже убрали из карточки, но он ещё опубликован, панель может отключить его вместе с удалением связи. Изменения клиентских параметров нужно подтвердить в том же окне. Если безопасный переход не подтверждён, панель указывает узел и причину отказа.
- Удаление через панель и MCP использует один план. Если план изменился, нужен новый предпросмотр. Если панель не смогла подтвердить результат удаления, проверьте журнал и состояние сети, не повторяя удаление.

- На карточке узла и обеих картах сети предпросмотр ждёт ответ до 180 секунд. Во время проверки виден индикатор, а при превышении времени панель сообщает, сколько секунд ждала.
- При неизвестном результате публикации обычного Apply кнопка «Проверить и завершить» сверяет все профили исходного плана без повторной отправки изменений. Если результат не подтверждён, оператор может после ручной проверки снять напоминание в этой вкладке. Это не означает успех и не снимает серверные блокировки.
- При подтверждённом обрыве SSH до первой записи о намерении изменить узел панель показывает узел и причину отказа. Она снимает блокировку только после проверки владельца и подтверждения закрытия каналов. Если исход неоднозначен, блокировка сохраняется.
- Переключение выхода дополнительного входа через релей теперь работает и при `noexec` на `/run`. Менять параметры монтирования не нужно. Предпросмотр проверяет работающий MAIN Xray и при отказе показывает узел и код проверки (`checkId`).
- Если при первом чтении MAIN панель получила отказ и подтвердила, что не отправляла изменений, она освобождает блокировку. После устранения причины можно заново открыть предпросмотр без «Проверить и завершить». При неопределённом результате блокировка сохраняется.
- Изменения подписи и флажка «Уникальное имя» у дополнительного входа видны в предпросмотре и попадают в подписку после подтверждения. Если меняется только имя, перезапуск Xray не требуется.
- Исправлено переключение выхода дополнительного входа на установках без `NODE_ENV`. Docker и Compose по умолчанию запускают панель в режиме `production`. Если переключение блокирует явно заданный режим или `C3_REBUILD_CHAIN_APPLY`, предпросмотр объясняет причину.
- При временном сетевом сбое во время подготовки Apply панель делает до трёх попыток начального подключения к релею или узлу MAIN в пределах общих 30 секунд на соединение. После начала удалённой команды повторов нет. Отказ авторизации или несовпадение ключа узла сразу останавливают подключение.
- При создании и перезаписи файлов по SFTP панель задаёт права `0644` для файлов служб и `0600` для закрытых ключей и конфигураций cc-agent и Hysteria. Для профилей Xray сохраняются более строгие права, заданные при установке. Ошибка установки прав прерывает загрузку.
- В Rebuild можно добавить дополнительный вход сразу с выходом через релей за одно применение, если нужный общий маршрут уже применён и не меняется. Промежуточной публикации через основной выход нет. Новые маршруты по-прежнему применяются отдельно.
- Если узел не может открыть окно проверки MAIN, предпросмотр показывает, какая проверка не прошла. Для файлов служб он подсказывает, что сверить на узле. Условия допуска к применению не изменились.

- В карточке управляемого узла Xray кнопка «Получить отпечаток» читает публичный ключ сохранённого адреса SSH и подставляет отпечаток в поле. Чтение само по себе ничего не сохраняет.
- Если нажать «Закрепить идентичность узла» с пустым полем, панель **доверяет первому подключению**. Она проверяет ключ при чтении идентификатора машины и сохраняет оба значения. Для независимой проверки можно вручную ввести отпечаток, сверенный в консоли сервера.
- После физической замены сервера сохраните новый адрес и реквизиты SSH в карточке. В окне «Заменить сохранённый ключ SSH-сервера?» панель покажет прежний и полученный отпечатки на отдельных строках. «Да» повторно проверяет новый ключ и закрепляет новую идентичность. «Нет» сохраняет прежнюю. Если карточка за это время изменилась, операцию нужно начать заново.
- Незавершённая операция Rebuild, отложенные учётные записи L2TP и действующие привязки блокируют замену. Карточка показывает причину отказа. После успешной замены панель сбрасывает устаревшие SSH-соединения этого узла.
- Обновлены тесты REALITY и современной карты сети: они проверяют удаление в транзакции и отображаемое состояние связи.

### EN

- When you remove a link, Rebuild lists the extra inbounds that will return to the default route. If an inbound was removed from the node card but is still published, Rebuild can withdraw it as part of the same operation. Confirm client setting changes in the removal dialog. If Rebuild cannot verify a safe transition, it shows the node and the reason.
- The panel and MCP use the same removal plan. A changed plan requires a new preview. If removal is unconfirmed, check the journal and network state before taking further action. Do not repeat the removal.
- Previews on the node card and both network maps now wait up to 180 seconds. A progress indicator shows that the check is running, and a timeout message reports how long it waited.
- When an ordinary Apply has an unknown publication outcome, the resolution action checks all profiles in the original plan without resending changes. Dismissing the reminder in the current tab after manual review does not indicate success or release server locks.
- If SSH disconnects before the first recorded intent to change a node, the panel identifies the node and the reason. It releases the lock only after verifying ownership and channel closure. An ambiguous outcome keeps the lock.
- Switching an extra inbound to a relay exit works with `/run` mounted `noexec`. No mount changes are required. Preview checks the running MAIN Xray instance and reports the node and check ID (`checkId`) on refusal.
- If the first MAIN read is refused and the panel verifies that no changes were dispatched, it releases the lock. After correcting the cause, open a fresh preview without running resolution. An uncertain outcome keeps the lock.
- Extra inbound label and Unique name changes appear in Preview and reach subscriptions after confirmation. Renaming alone does not restart Xray.
- Extra inbound exit changes now work when `NODE_ENV` is unset. Docker and Compose default to `production`. Preview explains when an explicit mode or `C3_REBUILD_CHAIN_APPLY` prevents a switch.
- On transient network failures, Apply makes up to three initial SSH connection attempts per relay or MAIN node within a shared 30-second connection budget. Authentication failure or host key mismatch stops the connection immediately. A remote command is never retried once started.
- SFTP uploads set `0644` for service files and `0600` for private keys and cc-agent and Hysteria configurations, including overwrites. Xray profiles retain stricter installation permissions. A permission error stops the upload.
- Rebuild can add an extra inbound with a relay exit in one Apply when the shared route is already applied and unchanged. The inbound is not published on the default exit first. New routes still require a separate Apply.
- If a node cannot open the MAIN verification window, Preview identifies the failed check and suggests what to inspect for service files. Apply requirements are unchanged.
- On managed Xray nodes, the fingerprint action reads the public SSH key at the saved address and fills in its fingerprint without saving it.
- Pinning a node identity with an empty field **trusts the first connection**. The panel checks the key while reading the machine ID and saves both. You can instead enter a fingerprint verified independently at the server console.
- After replacing a server, save its new address and SSH credentials. The replacement dialog shows the stored and observed fingerprints separately. Accepting rechecks the key and pins the new identity. Declining preserves the old identity. If the card changes during review, start again.
- Unfinished Rebuild operations, pending L2TP accounts and active bindings block replacement. The node card explains why. Successful replacement invalidates stale SSH connections for that node.
- Updated REALITY and modern network map tests cover transactional removal and the displayed link state.

## v1.6.56 — Основной выход и дополнительные входы

- В Rebuild новая связь с занятым приоритетом получает приоритет на 10 больше максимального среди активных обычных выходов того же узла. Панель показывает новое значение. При редактировании она отклоняет совпадение и называет конфликтующие связи. Geo-маршруты в этом выборе не участвуют.
- Если в базе остались одинаковые приоритеты, предпросмотр и применение останавливаются с `REBUILD_DEFAULT_EXIT_AMBIGUOUS`. Панель также останавливает непреднамеренную замену рабочего туннеля блокировкой при сохранении других выходов.
- При неизменных маршрутах можно добавить или удалить один дополнительный вход портала с подтверждением клиентских изменений. Для выхода через релей сначала примените вход с выходом «По умолчанию», затем отдельно примените выбор шлюза. Перед удалением верните вход на «По умолчанию» отдельным применением. Пока шлюз не применён, новый вход использует основной выход.

## v1.6.55 — Совместимость L2TP-реле

Исправлено: связи через релей с L2TP, установленным до 1.6.53, не применялись и не удалялись (ложный DIRECT_ROLLBACK_DRIFT).

Исправлено: после автоматического обновления strongswan (Debian security) панель отказывалась менять связи через релей (ложный RUNTIME_FOREIGN_CHANGE).

Исправлено исчезновение правила маршрутизации L2TP при перезапуске systemd-networkd. Установка и Apply включают сохранение сторонних правил и маршрутов на реле. Для ранее пострадавших релеев добавлено явное действие `repair-missing-rule`: оно восстанавливает правило 10077 по манифесту, если nft и маршрут полностью совпадают, и выполняет повторную аттестацию.

## v1.6.52 — Выходы дополнительных входов / Extra inbound exits

- RU: В Rebuild можно выбрать прямую связь портал → шлюз для отдельного дополнительного входа. Новый черновик связи нужно сначала применить. Геоправила портала выполняются первыми, подписка не меняется. Preview показывает смену маршрута; связь, которая ещё используется входом, удалить нельзя.
- EN: In Rebuild, an extra portal inbound can use a selected direct portal-to-bridge link. Apply a newly drafted link before selecting it. Portal Geo rules take precedence; subscription entries are unchanged. Preview shows route changes, and links still used by an inbound cannot be removed.

## v1.6.51 — Состояние связей и журнал Rebuild / Link state and Rebuild journal

### RU

- Карта показывает единое состояние связи, время проверки и RTT reverse TCP-туннеля на слушателе. Во время паузы проверок из-за Apply сохраняется прежний цвет связи, но приглушённый и с пояснением. Это не новая проверка работоспособности.
- Apply и удаление связи показывают этап, узел и процент; журнал содержит время, результат и безопасную причину отказа. После потери ответа панель проверяет исходную операцию по ID и не повторяет запись.
- Добавлены тексты ошибок RU/EN/ZH и безопасные идентификаторы отказавших проверок Withdraw. Порядок остановки и запуска `cc-agent` не менялся.
- В карточке узла кнопки деплоя и удаления каскадной связи используют Rebuild-предпросмотр вместо классического API. Для удаления учитывается доступность обоих серверов.

### EN

- The map shows one link state, the last check time, and listener-side RTT for reverse TCP tunnels. When Apply pauses health publishing, the preceding edge color is retained, dimmed, and labeled as paused; it is not a fresh health check.
- Apply and link deletion show the stage, node, and percentage. The journal records time, outcome, and a safe refusal reason. If a response is lost, the panel checks the original operation by ID without resending the write.
- Added RU/EN/ZH error messages and safe Withdraw fence diagnostics. The `cc-agent` stop/start sequence is unchanged.
- Cascade-link deploy and delete on a node card use Rebuild Preview instead of the Classic API. Removal follows the server's reachability plan.

## v1.6.49 — Удаление связи с недоступным сервером / Remove a link with an unreachable endpoint

### RU

- При `C3_REBUILD_REMOVE_UNREACHABLE=1` можно удалить связь из панели на карте или в карточке узла, если один или оба конца недоступны. Удаление и запись аудита атомарны; конфигурации на узлах не меняются.
- Если доступен один конец, после удаления панель предлагает штатный предпросмотр его компонента. Apply требует отдельного подтверждения. Зависимые связи, выходы порталов и учёток по-прежнему блокируют удаление. При неизвестном исходе не повторяйте операцию.
- Чтобы удалить карточку узла, сначала удалите каждую из его связей, затем подтвердите удаление карточки отдельно. Изменения порядка остановки и запуска `cc-agent` в выпуск не входят.

### EN

- With `C3_REBUILD_REMOVE_UNREACHABLE=1`, the map and node card can remove a link from the panel when one or both endpoints are unreachable. Removal and its audit record are atomic and do not modify host configurations.
- When one endpoint remains reachable, confirmed removal offers the regular Preview for its component. Apply requires separate confirmation. Dependent links and portal or account exits still prevent removal. Do not repeat an operation with an unknown outcome.
- Remove each incident link before confirming node deletion separately. This release does not change the `cc-agent` stop/start sequence.

## v1.6.48 — Выход для учётки L2TP / Per-account L2TP exits

### RU

- Для учётки L2TP можно выбрать напрямую связанный с релеем шлюз, с гео-маршрутами релея или без них, либо сохранить общий маршрут («Наследовать»).
- Между подготовленными выходами можно переключаться без разрыва L2TP и перезапуска Xray. «Переключить сразу» закрывает только подходящие TCP-соединения этой учётки после проверки применения. Первый и последний выходные профили требуют обычного применения профилей.
- Межрелейный выход и применение индивидуального выхода при активной развилке в компоненте не поддерживаются. Для старой сетевой установки релея сначала нужен обычный Apply. Перед удалением учётки с выходом верните и примените «Наследовать».
- Упакованный помощник DIRECT передаётся через stdin в том же SSH-соединении, с проверкой размера и SHA-256. [Заметки для оператора](docs/release-v1.6.48.ru.md).

### EN

- An L2TP account can select a directly linked bridge, with or without the relay's geo routing, or inherit the relay's existing default.
- Switching between prepared exits does not disconnect L2TP or restart Xray. **Switch now** closes only matching TCP connections for that account after verification. The first and last exit profiles require a regular profile Apply.
- Multi-relay account exits and account-exit Apply in a component with an active scoped branch are not supported. Legacy relay layouts require a regular Apply first. Accounts with an assigned exit must return to **Inherit** before deletion.
- The packaged DIRECT helper is sent over stdin on the same SSH connection, with length and SHA-256 validation. [Release notes](docs/release-v1.6.48.md).

## v1.6.47 — Переаттестация релея и развилка

- Панель может подтвердить текущую конфигурацию MAIN/TCP релея L2TP без перезапуска, если файл совпадает с опубликованным и выполняются проверки живого Xray. Переустанавливать L2TP не нужно.
- Применение выделенной развилки между релеями по-прежнему требует `C3_REBUILD_CHAIN_APPLY=1`. Возврат на общий маршрут и обратный переход выполняются поэтапно, с журналом и проверкой результата.
- Подтверждённое применение без изменений снимает пометку возвращённого к рабочей конфигурации черновика около живой развилки. Это только запись в БД, без перезапусков и без подмены статуса связи. При неподтверждённом восстановлении агента панель возвращает короткий код проверки, не раскрывая журнал или секреты.
- После подтверждённого удаления L2TP из обзора строка релея и список учётных записей обновляются без перехода на другую страницу. При установке рядом со шкалой и этапом виден процент. Если проверка не подтвердила очистку после прерванной установки (`503 RECHECK`), панель объясняет, что делать дальше, без внутренних подробностей.
- С выключенным флагом панель не запускает поэтапное применение выделенных каналов. Обычные маршруты и подписки работают как прежде; уже работающие каналы не удаляются при старте. Предпросмотр без изменений доступен, изменение выделенного канала получает отказ без записи профилей.
- Ограничения: отдельного действия `settle-committed` для старого зависшего замка нет; переаттестация при активном BRIDGE и несовпадении общего пина получает отказ; физическая правка соседней связи при живой развилке пока безопасно отклоняется. Не удаляйте замок и не повторяйте операцию с неизвестным исходом вручную. [Памятка оператора](docs/release-v1.6.47.ru.md).
- У команды DIRECT остаётся 76 байт запаса на один аргумент (130 996 из 131 072 байт). Для 1.6.48 стоит вынести упакованный помощник из аргумента в отдельную передачу по проверенному каналу и измерить новый запас.
- **Не откатывать приложение при незавершённом Apply.** Возврат версии не отменяет уже применённые маршруты и не завершает удерживаемую операцию.

## v1.6.46

- При неподтверждённом восстановлении `cc-agent` Serial MAIN Apply возвращает фиксированный `error.failure.checkId` и пишет его в журнал панели. Содержимое журнала агента и вывод системных команд не передаются. Таймауты и правила удержания замка не изменились.
- Одноразовые SSH-соединения DIRECT и MAIN Apply используют keepalive каждые 12 секунд (до трёх пропущенных ответов). Повторного подключения нет. При отказе проверки перед ACK Serial Apply пишет в журнал панели имя проверки и, для пира, последние четыре символа ID узла; исход операции и правила удержания замка не меняются.
- `reattest-main` может обновить устаревший TCP-пин вместе с MAIN: байты должны совпасть с публикацией панели, живой Xray — запуститься после записи этого файла, а BRIDGE — быть неактивным. Службы и остальные поколения не меняются. Ограничение: при активном BRIDGE и несовпадении общего пина — отказ `target-direct-bridge-active` без записи. В бэклоге — отдельный пин BRIDGE и штатная переаттестация этого случая.
- Serial Apply записывает квитанцию, привязанную к плану, в той же MongoDB-транзакции, что и публикацию. Исходные SSH-соединения проверяются до отправки COMMIT и при получении его подтверждения. После подтверждения потеря SSH к пиру лишь журналируется (последние четыре символа ID узла и имя проверки); для снятия замка всё равно нужны `finish=applied`, терминальное доказательство, majority-readback бизнес-данных и подтверждённое завершение удерживаемых сессий записи.
- Известное ограничение: отдельного действия `settle-committed` для замка, оставшегося после сбоя, пока нет. Не повторять Apply и не удалять замок вручную. Зафиксировать фазу журнала и результат majority-readback, сохранить БД, журнал и артефакты и передать оператору. На изолированном TEST допустим полный холодный возврат БД и затронутых MAIN-профилей из одного проверенного предоперационного снимка: сначала `DRY=1` штатного restore, только после успешной проверки — холодное восстановление с сохранением текущего состояния в архив; затем штатный `reattest-main` на затронутом DIRECT-релее и свежие Preview. Это не способ снять замок в действующей БД и не процедура для PROD.
- Снятие развилки с выделенным каналом проходит с журналом и обратимыми шагами: портал → селектор → транзит → исходящие соединения → слушатели. Конфигурация общего маршрута сохраняется.
- Preview и Apply не блокируются, если наблюдаемые профили уже совпадают с целевыми, включая выделенный канал. Для неподдерживаемого изменения соседней связи панель показывает причину отказа без записи профилей.

## v1.6.45

- Serial Apply на L2TP-релее сверяет MAIN с текущей удерживаемой сессией после обычного Apply; загрузка и поколения остальных служб по-прежнему должны совпадать с сохранённым снимком.

## v1.6.44

- Исправлен разбор свойств systemd в Python-наблюдателе serial MAIN.
- Проверка маршрута serial MAIN не считает страновые `geoip:XX` совпадением с loopback, сохраняя правила Geo-RU и их порядок.
- При старте с включённым serial Apply панель создаёт приватные каталоги журнала и артефактов MAIN и отказывает при небезопасных правах или владельце.
- Блокировка снимается при доказанном отсутствии отправок; в интерфейсе видна фаза журнала, а неизвестный исход не разрешает повтор.
- Лимит нативного MAIN proof увеличен до 32 МиБ с сохранением проверки ELF и архитектуры.
- DIRECT подтверждает отсутствующий bridge при штатном `UnitFileState=not-found`; причины отказа фиксируются внутренними кодами в журнале панели.
- Добавлена изолированная проверка штатного Python-наблюдателя и выбора маршрута через L2TP DIRECT и релей с Geo-RU.

## v1.6.43

- Обычный Apply на L2TP-релее больше не отказывает из-за сохранённого штатного отключённого `xray-bridge.service` с неизменённым пустым профилем.

## v1.6.42 — Цепочки релеев / Relay chains

- В Rebuild можно связать несколько релеев в цепочку и выбрать для каждого портала свой конечный бридж. Предпросмотр показывает путь и предупреждает, если применить его нельзя.
- После перезагрузки релея панель снова может проверять учётки L2TP. Создавать их заново не нужно.
- После обновления каждому узлу с основным профилем Xray (MAIN) в цепочке нужен один обычный Apply. Предпросмотр подскажет, какие узлы ещё не обновлены.
- Выбор выхода по существующим общим каналам работает без флага. Применение цепочки с новыми выделенными межрелейными каналами требует `C3_REBUILD_CHAIN_APPLY=1`; по умолчанию оно выключено. [Памятка оператора](docs/release-v1.6.42.ru.md).
- Xray setup fails if the final authenticated agent probe confirms the runtime API is down after a requested restart. No cascade redeploy or wizard completion follows that failure. Setup without a restart can still complete while Xray is offline.
- Missing or unusable Xray health proof is reported as `unknown`, not as an outage. Setup reports an explicit warning; the node does not show as online, its online-user count is cleared, and no `node.offline` webhook is emitted for an unsupported or invalid probe.

## v1.6.41 — Локальный Caddyfile / Local Caddyfile

- Source-updater: локальные настройки Caddy можно вынести из Git в `Caddyfile.local` и указать его через `CADDYFILE` в `.env`. Без переменной используется штатный файл. [Памятка оператора](docs/release-v1.6.41.ru.md).
- Source updater: keep custom Caddy settings in an untracked `Caddyfile.local` and select it with `CADDYFILE` in `.env`. The stock file remains the default.

## v1.6.40 — Установка и восстановление L2TP / L2TP install and recovery

- На странице L2TP допуск, установка, проверка результата и удаление обновляют состояние без ручной перезагрузки. При установке видны процент, этап и конкретная причина сбоя.
- The L2TP page updates admission, installation, recovery and removal status without a manual reload. Install shows progress, the current stage and the specific failure reason.
- На релее с допуском из базы известные чужие настройки удаляются только после отдельного одноразового подтверждения. Активный VPN, занятые порты, PPP-сессии и непроверенные настройки блокируют изменения.
- On a relay with database-backed admission, known foreign settings are removed only after separate, one-time consent. Active VPN, occupied ports, PPP sessions and unverified settings block changes.
- При подтверждённом откате панель сообщает причину и, если применимо, что исходные настройки восстановлены. При неизвестном исходе установка не повторяется автоматически. [Памятка оператора: выкладка и откат](docs/release-v1.6.40.ru.md).
- Confirmed rollback reports the reason and, when applicable, restoration of the original settings. An unconfirmed outcome never triggers an automatic Install retry.

## v1.6.39 — Обновление L2TP / L2TP overview refresh

- После подтверждения допуска обзор L2TP обновляется автоматически. Когда действия заблокированы, причина видна рядом с релеем.
- The L2TP overview refreshes automatically after admission confirmation. If actions are locked, the affected relay row explains why.
- Проверка хоста видна сразу после Install. Итоги установки, восстановления и допуска видны и вверху, и в строке релея; при отказе там остаётся причина, при сверке результата — обратный отсчёт.
- Install shows the host check immediately. Install, recovery and admission results appear at the top and in the relay row, including refusal reasons and the reconciliation countdown.

## v1.6.38 — Свой выход портала / Per-portal exits

- На одном общем Rebuild-релее каждый портал может выбрать свой бридж и решить, использовать ли шлюз РФ. Выбор сохраняется по ноде, а канал определяется приоритетом. [Заметки о выпуске](docs/release-v1.6.38.ru.md).
- Portals sharing one Rebuild relay can select their own exit node and opt in or out of the relay’s geo routes. The active link is selected by priority. [Release notes](docs/release-v1.6.38.md).

## v1.6.37 — Длительные подключения Xray / Long-lived Xray connections

- Открытые подключения не исчезают по возрасту последнего подключения. cc-agent 1.6.1 отличает пустой список клиентов портала от отсутствия данных учёта. [Заметки о выпуске](docs/release-v1.6.37.ru.md).
- Open connections no longer expire based on their start time. cc-agent 1.6.1 distinguishes an empty portal client list from unavailable tracking data. [Release notes](docs/release-v1.6.37.md).

## v1.6.36 — Счётчик клиентов на карте / Map client count

- Новая карта обновляет топологию каждые 10 с на видимой вкладке и сразу сверяет счётчик с открытым списком клиентов. [Заметки о выпуске](docs/release-v1.6.36.ru.md).
- The modern map polls every 10 s while visible and updates the count immediately from the open client list. [Release notes](docs/release-v1.6.36.md).

## v1.6.35 — IP подключённых клиентов на карте / Client IPs on the map

- Администратор видит IP, регион и организацию ASN при наведении на счётчик клиентской Xray-ноды. Нужны cc-agent 1.6.0 и политика `statsUserOnline`. [Заметки о выпуске](docs/release-v1.6.35.ru.md).
- An administrator can see client IPs, regions and ASN organizations from a client-facing Xray node's count. Requires cc-agent 1.6.0 and `statsUserOnline`. [Release notes](docs/release-v1.6.35.md).

## v1.6.34 — Исправление счётчика клиентов / Client count fix

- Счётчик клиентов на дашборде снова показывает подключённых клиентов, даже если журнал доступа Xray выключен. [Заметки о выпуске](docs/release-v1.6.34.ru.md).
- The dashboard client count shows connected clients again, even when Xray access logging is disabled. [Release notes](docs/release-v1.6.34.md).

## v1.6.33 — Reality Guard, VLESS Encryption, mKCP и карта Rebuild / Reality Guard, VLESS Encryption, mKCP and the Rebuild map

Нумерация: номер версии форка = последняя версия оригинала CELERITY, из которой перенесены функции, + 0.0.1. Эта версия основана на оригинале 1.6.32 (новая карта сети) и заменяет внутренний номер 1.5.0.
Numbering: fork version = the latest upstream CELERITY version whose features were ported, + 0.0.1. This release is based on upstream 1.6.32 (new network map) and supersedes the internal number 1.5.0.

### RU

- **Reality Guard:** уведомляет о подтверждённых сбоях публичных целей REALITY на подходящих клиентских нодах `standalone` и `portal`. По умолчанию выключен глобально и на каждой ноде; цели автоматически не меняются.
- **VLESS Encryption:** включается отдельно для клиентских входов Xray. Для аутентификации сервера доступны X25519 и, при наличии поддержки, ML-KEM-768. Без включения подписки не меняются. Сохранение ноды и Apply не меняют шифрование защищённых входов Rebuild.
- **Связи mKCP в Rebuild:** UDP, Xray 26.6.1+ на обоих концах, защита `none` или TLS, не REALITY. Сохраните черновик, проверьте Preview и подтвердите Apply. `cc-agent` 1.5.1 не подтверждает работу mKCP.
- **Карта Rebuild:** Цепочки, Граф и Карта. Новая связь сначала сохраняется как черновик; отмена Preview его не удаляет. Применение только по явному подтверждению. Статус «не проверено» отличается от ошибки и онлайн. В инспекторе можно изменить активную связь. Отмена Preview оставляет правку на карте с пометкой «Есть неприменённые изменения».
- **Firefox и CSRF:** `Referrer-Policy: same-origin` не передаёт реферер вовне. Защищённые операции записи с `Origin: null` требуют `Sec-Fetch-Site: same-origin` и действительный CSRF-токен.

[Памятка оператора](docs/release-v1.6.33.ru.md).

### EN

- **Reality Guard:** reports confirmed failures of public REALITY targets on eligible `standalone` and `portal` client nodes. Off globally and on every node by default; targets are never replaced automatically.
- **VLESS Encryption:** opt-in per Xray client inbound, with X25519 and, where supported, ML-KEM-768 for server authentication. Existing subscriptions stay unchanged when it is off. Node Save and Apply do not change encryption on protected Rebuild inbounds.
- **mKCP links in Rebuild:** UDP, Xray 26.6.1+ at both endpoints, `none` or TLS security, not REALITY. Save the draft, review Preview, and confirm Apply. `cc-agent` 1.5.1 cannot verify mKCP at runtime.
- **Rebuild map:** Chains, Graph, and Map views. New links are saved as drafts; canceling Preview keeps the draft. Apply requires explicit confirmation. Unverified is distinct from error and online. Edit active links in the inspector. Canceling Preview keeps the edit on the map as an unapplied change.
- **Firefox and CSRF:** `Referrer-Policy: same-origin` keeps referrers off external requests. Protected writes with `Origin: null` require `Sec-Fetch-Site: same-origin` and a valid CSRF token.

[Operator release notes](docs/release-v1.6.33.md).

## v1.4.2 — Rebuild, L2TP, API и MCP / Rebuild, L2TP, API and MCP

### RU

- **Второй выход через бридж:** исправление рассчитано только на точную штатную пустую заглушку Xray. Для этого случая не нужна переустановка L2TP ни после новой установки, ни на релеях с L2TP, установленным в v1.4.1. Если заглушку нельзя подтвердить, не заменяйте неизвестный профиль.
- **Результаты действий в панели:** панель показывает подтверждённый результат и обновляет данные запросами на чтение. При неизвестном исходе проверяет его около пяти минут; если подтверждения нет, кнопки остаются заблокированными. Не повторяйте операцию.
- **Install:** показывает реальные этапы, в том числе распаковку и настройку пакетов по отметкам APT. До резервирования установки и действий APT проверяет применённую связь от релея к бриджу и совпадение профиля MAIN с отпечатком Apply. Старым связям без такого подтверждения может понадобиться обычный Apply.
- **Допуск релея:** через консоль провайдера сверяйте фактический тип публичного ключа SSH, SHA-256 от его декодированных байтов и идентификатор машины. Секреты для сверки не нужны.
- **Настройка Xray через API и MCP** использует те же сценарии по ролям, что и панель. Бридж остаётся только выходом (exit-only), без установки `cc-agent` и запуска службы при настройке.
- **MCP:** лимит JSON-запроса не изменился (100 КиБ). HTTP `413` теперь явно просит уменьшить размер запроса.

`cc-agent` остаётся на версии **1.5.1**. [Памятка оператора](docs/release-v1.4.2.ru.md).

### EN

- **Second bridge exit:** the fix is limited to the exact canonical empty Xray placeholder. This case does not require reinstalling L2TP on either new installations or relays installed under v1.4.1. Do not replace an unknown profile if the placeholder cannot be verified.
- **Panel action outcomes:** the panel acknowledges confirmed results and refreshes with read-only requests. If an outcome is uncertain, it checks for about five minutes; if unconfirmed, controls stay locked. Do not retry the operation.
- **Install:** shows actual stages, including unpacking and setup milestones from APT. Before reserving the installation or touching APT, it checks for an applied relay-to-bridge link and a MAIN profile that matches the Apply fingerprint. Older links without that proof may need a normal Apply.
- **Relay admission:** use the provider console to compare the actual SSH public key type, the SHA-256 digest of its decoded bytes, and the machine ID. The comparison needs no secrets.
- **API and MCP Xray setup** follows the same role-specific path as the panel. Bridge setup remains exit-only, without installing `cc-agent` or starting the service.
- **MCP:** the JSON request limit remains 100 KiB. HTTP `413` now tells clients to send a smaller request.

`cc-agent` stays at **1.5.1**. [Operator release notes](docs/release-v1.4.2.md).

## v1.4.1 — Rebuild и L2TP / Rebuild and L2TP

### RU

- **Карта Rebuild:** сохранение связи создаёт черновик. Перед Apply панель показывает, какие профили изменятся. Статус `deployed` означает, что конфигурация применена, а не что трафик клиента уже проходит.
- **L2TP-релеи:** одна учётная запись работает на установленных релеях; адрес клиент получает из пула конкретного релея. Действие «Разрешить L2TP» проверяет SSH-ключ хоста и идентификатор машины. Допуск не запускает Install.
- **Install из панели** может подготовить недостающие пакеты VPN на поддерживаемом Debian 13 amd64 при допуске из БД. **Remove** снимает L2TP с выбранного релея, не удаляя общий справочник учёток. Удаление самой ноды — отдельное действие с предпросмотром и подтверждением последствий для клиентов.
- **cc-agent 1.5.1** сохраняет пользователей Xray при повреждении локального `users.json` и не теряет свежую активность reverse-связи при сбросе счётчиков. Обновление панели не обновляет агентов на нодах.

[Переход с 1.3.3.12: настройки и проверка после обновления](docs/release-v1.4.1.ru.md).

### EN

- **Rebuild map:** saving a link creates a draft. Preview shows which profiles will change before Apply. `deployed` means the configuration was applied, not that client traffic has been verified.
- **L2TP relays:** one account works across installed relays; each relay assigns an address from its own pool. “Allow L2TP” checks the SSH host key and machine ID. Granting admission does not run Install.
- **Install from the panel** can prepare missing VPN packages on supported Debian 13 amd64 relays with a database-backed grant. **Remove** uninstalls L2TP from one relay without deleting the shared account directory. Deleting the node itself has a separate preview and confirmation of client impact.
- **cc-agent 1.5.1** preserves Xray users when the local `users.json` is damaged and retains fresh reverse-link activity evidence across a counter reset. Upgrading the panel does not upgrade node agents.

[Upgrading from 1.3.3.12: settings and post-upgrade checks](docs/release-v1.4.1.md).

## CC Agent 1.5.1

- Preserve Xray users when `users.json` is missing, invalid, or conflicts with the managed clients at startup. Recovery requires a successful full panel `/sync`; `users.json` saves are atomic.
- Preserve fresh reverse-link activity evidence when `/stats` resets billing counters mid-sample. Draining an old balance alone does not establish activity.
- The agent build uses `cc-agent-v1.5.1`, separate from panel `v1.4.1`, and produces Actions artifacts only.

## CC Agent 1.5.0

- **CC Agent 1.5.0** adds authenticated `GET /xray-health`. It checks the local Xray runtime API without resetting traffic counters. `GET /health` still reports agent liveness only.

See the [local Xray status rollout note](docs/xray-runtime-status-rollout.md) for release sequencing.
