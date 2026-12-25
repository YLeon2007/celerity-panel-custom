# 14. Единый писатель MAIN

**Цель:** сохранить изменения `/usr/local/etc/xray/config.json` на одном узле. Срез `59bac455`. В `1cbc079e:cc-agent/tests/main_publication_red.md` агент прочитал старый MAIN, Setup заменил файл, тест прочитал новые маршруты, затем агент вернул прежние с новыми клиентами. Исходники обоих издателей совпадают со срезом. Это офлайн-доказательство, на PROD гонку не наблюдали. Общего писателя пока нет: следующий запуск Xray может загрузить прежние маршруты.

## Кто пишет

`G` означает `flock` на inode каталога `/etc/systemd/system`, а не на lock-файле внутри. Панельные блокировки не удерживают этот inode.

- **S · Setup.** [Хост](../../src/services/xraySetupRuntime.js#L225-L238): временный сосед, размер, права, `mv`; при отсутствии каталога [Bridge Setup](../../src/services/xraySetupRuntime.js#L64-L85) может опубликовать его с пустым MAIN. [Панель](../../src/services/rebuildRelayRoleGuard.js#L91-L149): владение Rebuild либо Classic-аренды; [затем](../../src/services/nodeSetup.js#L1375-L1392) опциональный restart Xray и в полной установке [restart агента](../../src/services/nodeSetup.js#L1686-L1690). `G` нет.
- **R · Обычный Rebuild без DIRECT.** [Парный Apply](../../src/services/rebuildTransport.js#L1563-L1583): аренда Rebuild, `mv` для BRIDGE, затем для MAIN, restart/active. `G` нет. [Membership](../../src/services/rebuildOrdinaryMembershipApply.js#L77-L142) останавливает агента выбранного портала, сверяет MAIN после STOP и запускает агента после записи. [Shared flock родителя MAIN](../../src/services/rebuildMembershipWriterFence.js#L25-L65) конфликтует с F, но не заменяет `G`.
- **C · Classic SFTP.** [Sync](../../src/services/syncService.js#L836-L887) и [Classic cascade](../../src/services/cascadeService.js#L2008-L2069), прямой/пуловый [SFTP](../../src/services/sftpWrite.js#L22-L56): усечение, chmod, [reload агента или restart Xray](../../src/services/syncService.js#L1103-L1163). [Classic-аренда](../../src/services/classicNodeConfigWrite.js#L13-L81) условна. Standalone Sync в Rebuild берёт его аренду; managed Sync посылает пользователей агенту, файл сам не пишет.
- **K · Scoped Classic.** [Аренды обоих узлов](../../src/services/cascadeService.js#L340-L375), [MAIN источника, иногда цели](../../src/services/cascadeService.js#L781-L799): [проверенный stage → `mv` → restart → readback](../../src/services/cascadeService.js#L836-L870). `G` нет.
- **U/L/T · Старые L2TP-пути.** **U**: [simple uninstall](../../src/modules/relay-l2tp/services/l2tpSimpleService.js#L1055-L1087) под Classic-допуском и арендой [усекает MAIN на месте](../../src/modules/relay-l2tp/services/l2tpSimpleService.js#L170-L215), перезапускает активный Xray. **L**: install/TEST-нормализация/rollback, [панельная аренда](../../src/modules/relay-l2tp/workers/l2tpOperationWorker.js#L595-L623); [activate](../../src/modules/relay-l2tp/node-artifacts/l2tp/activate-xray.sh#L245-L288) и [rollback](../../src/modules/relay-l2tp/node-artifacts/l2tp/rollback.sh#L141-L178) заменяют/удаляют, затем [restart/stop](../../src/modules/relay-l2tp/node-artifacts/l2tp/rollback.sh#L248-L258). **T**: [topology runner](../../src/modules/relay-l2tp/node-artifacts/topology/runner.sh#L317-L332), свой flock профиля, [commit/rollback](../../src/modules/relay-l2tp/node-artifacts/topology/runner.sh#L1005-L1088): `mv` или unlink, restart/stop, квитанция. Ни один не берёт `G`.
- **D · DIRECT.** [`G` на команду](../../src/services/rebuildRelayDirectHost.py#L9752-L9782); Install, Apply, Remove/rollback через [проверку предобраза, replace и fsync](../../src/services/rebuildRelayDirectHost.py#L456-L515). [Apply](../../src/services/rebuildRelayDirectHost.py#L6480-L6489) и [Remove](../../src/services/rebuildRelayDirectHost.py#L7500-L7536) связывают файл, перезапуск и readback; отдельные RPC не держат `G` непрерывно. Агент не исключён самим DIRECT.
- **H/F · Проверяемые Rebuild.** **H**: [held MAIN](../../src/services/rebuildTransitMainWire.py#L477-L525), `G` через STOP, [replace](../../src/services/rebuildTransitMainWindow.py#L471-L509), активацию, START и сверку; [STOP проверяет cgroup, завершение и финальный flush](../../src/services/rebuildTransitMainWindow.py#L359-L399). **F**: [family receiver](../../src/services/rebuildTransport.js#L378-L414), `G` → exclusive flock родителя; [STOP допустимого агента → повторная проверка → replace](../../src/services/rebuildTransport.js#L528-L576), [hot RPC или restart/readback](../../src/services/rebuildTransport.js#L590-L624), возврат агента без полного ожидания стартовой сверки.
- **A · cc-agent.** [Debounce и финальный flush](../../cc-agent/configfile.go#L71-L131), [старт/повторная сверка](../../cc-agent/main.go#L226-L265), [`/restart`](../../cc-agent/api.go#L332-L346). Мьютекс процесса; меняет `clients`, [пишет весь файл](../../cc-agent/configfile.go#L198-L283) через [fsync/rename/fsync](../../cc-agent/configfile.go#L341-L380). Xray перезапускают `/restart` и startup heal. [Обновление агента](../../src/services/nodeBinaryUpdatesHost.py#L445-L459), Setup и [настройки логов](../../src/services/accessLogs/provisionService.js#L274-L283) вызывают тот же писатель.
- **X · Вне обычного контура.** [Восстановление профиля](../../scripts/test-node-isolation/original_effects.py#L368-L388): отдельный maintenance hold, проверяемая атомарная замена → состояние службы, клиенты и сверка; TEST дополнительно держит [flock runner](../../scripts/test-node-isolation/node_originals.py#L687-L714). Сюда же относятся ручной SSH/installer ([внешний Setup-скрипт](../../src/services/nodeSetup.js#L1010-L1018)), произвольные задания и алиасы путей: полного списка внешних писателей по Git нет.

## Пары на одном узле

Без защиты: первый собрал профиль → второй записал → первый заменил весь файл, потеряв запись второго. Readback видит уже случившуюся подмену, но не предотвращает следующую. C и U могут оставить усечённый файл. Матрица описывает штатные пары.

```text
      S  R  C  K  U  L  T  D  H  F  A  X
S    pc  p pc  c  c  c  c  p  p  p  !  x
R        p  p  m  m  m  m  p  p  p q*  x
C          pc  c  c  c  c pm pm pm  !  x
K              c  c  c  c  m  m  m  !  x
U                 c  c  c  m  m  m  !  x
L                    c  c  m  m  m  !  x
T                       t  m  m  m  !  x
D                          g  g  g  !  x
H                             g  g  q  x
F                                g  q  x
A                                   a  x
X                                      x
```

**g/t/a:** `G`, flock runner или мьютекс агента разделяют публикации. Между RPC нужен свежий предобраз. **p/c:** общая аренда Rebuild/Classic на весь цикл; Setup [отказывает на занятом реле/резерве](../../src/services/rebuildRelayRoleGuard.js#L314-L325). **m:** [несовместимые режимы](../../src/services/rebuildMode.js#L34-L43); старый helper и выданный SSH не остановлены. **q:** защита до START; F проверяет STOP, H также финальный flush. `q*` лишь для выбранного Membership, прочие R как `!`. **!**: возможна потеря; только S/A воспроизведена, остальные пары выведены из кода. **x:** только доказанное окно обслуживания; T и TEST-restore делят flock runner. Вне этих условий проверка предобраза сужает окно, но не делает `rename` условным.

## Проект перехода

1. **Один `G`.** Закрыть старые входы, дождаться выданных команд. Порядок: допуск → `G` → flock профиля/runner. Читать MAIN под `G`, агенту сливать только `clients` со свежим файлом. Держать `G` через атомарную замену, `fsync` файла и каталога, readback и подтверждение активации. SFTP только в stage. Flock не остановит root вне протокола.
2. **Финальный flush.** До захвата `G` панелью закрыть допуск других писателей и независимый START (запрет переживает сбой). Агент закрывает приём, гасит таймеры, ждёт начатые работы, сохраняет `users.json`, делает flush под `G` и подтверждает выход. Панель берёт `G` и читает свежий MAIN; снимает `G` перед START, запрет оставляет до сверки агента и живых клиентов. [Старый STOP](../../src/services/rebuildTransitMainWindow.py#L389-L399) с новым flush под `G` взаимно блокируется. Для уже held H нужен flush под исходным hold без повторного захвата либо отказ до начала операции. Heal только при доказанно устаревших живых клиентах.
3. **Версии и отказ.** Новая панель + старый агент: прежний режим без общей защиты либо доказанный STOP до `G`, запрет возобновления и сверка после START. Старая панель + новый агент: совместимый режим без нового flock либо запрет мутаций. До rename сохранить intent и предобраз. После rename без ACK исход неизвестен: сверить файл, поколение Xray и jobs, не повторять вслепую. Зависший владелец: HOLD по тайм-ауту, без снятия по TTL и подмены inode. После выхода владельца и потомков откат под `G` только поверх доказанного собственного результата. Версии откатывать после дренажа.

## Что даёт 1.6.97

В штатном режиме Rebuild (`C3_REBUILD_ENABLED=true`) панель сохраняет отпечаток маршрутизации MAIN только после подтверждённой публикации или сверки в охваченных путях Setup, Apply/Rebuild, DIRECT и полной синхронизации standalone Xray. Перед первой возможной записью охваченный путь сбрасывает прежний отпечаток под своим существующим допуском; без подтверждённой majority-метки он не отправляет запись. Setup учитывает карточки того же хоста, найденные штатной проверкой идентичности. `initScript` в Hysteria Setup тоже может задеть MAIN, поэтому сбрасывает сравнения; новый эталон он не создаёт. `POST /api/nodes/:id/update-config` и полная синхронизация standalone Xray через `POST /api/nodes/:id/sync` при отказе возвращают `409 C3_MAIN_DRIFT_MARK_UNCONFIRMED`. Успешный ответ `/sync` подтверждает лишь начало, не публикацию. Незавершённая или неподтверждённая публикация не образует новый эталон. Новую версию агента и новый lock не вводим; плоскость трафика не меняется.

Предупреждение появляется только после расхождения на **следующем уже существующем чтении MAIN**, которое подключено к проверке. Если после сверки операция сбросила или уже заменила эталон, узел показывает последнее обнаруженное расхождение отдельно от текущего состояния. Для истории сохраняются только ID операции, которая дала сравниваемый эталон, и время обнаружения. Нет отдельного SSH-поллинга, автоматической правки или доказательства, кто записал файл. Клиенты и настройки логирования не сравниваются. Старые пути L2TP и ручной SSH не подтверждают новый эталон; отсутствие предупреждения не доказывает отсутствие записи или исправность трафика.

### Срок жизни эталона и возврат с 1.6.96

Диагностика использует уже проверенный [штатный допуск Rebuild](../../src/services/rebuildMode.js#L34-L43), без второго флага. ON — только точное `C3_REBUILD_ENABLED=true`; перезапуск в ON сохраняет подтверждённые отпечатки. OFF — флаг не задан или равен `false`; любые другие значения, а также сочетание ON с `C3_SETTINGS` или конфликтующими флагами, по-прежнему отклоняются штатной проверкой. Фиксированный Classic-лаунчер с `C3_SETTINGS` остаётся в OFF.

В OFF штатные писатели не ставят метки и не получают отказов из-за диагностики. После подключения к MongoDB панель делает одну попытку сброса с `w: majority` и тайм-аутом 2 с. Сброс без upsert не создаёт коллекцию. Если попытка не подтвердилась, панель пишет предупреждение без данных узлов и продолжает запуск. В фоне она повторяет сброс по одной попытке с паузой 30 с до первого подтверждения. При остановке панель отменяет таймер и дожидается уже начатой попытки, прежде чем отключить MongoDB.

Если за весь сеанс OFF ни один сброс не подтвердился, старая запись может сохраниться. При первой сверке после возврата в ON возможно ложное предупреждение. Оно не меняет MAIN и не блокирует Apply. Чтобы исключить это предупреждение, до запуска ON выполните ручной сброс и контрольное чтение по инструкции ниже. При смене режима дождитесь полной остановки прежней панели и её писателей: сброс не координирует одновременные экземпляры разных режимов. Для [восстановления БД](../panel-backup-restore.md) подтверждённый сброс под существующим lock по-прежнему обязателен до импорта независимо от режима; архив не восстанавливает коллекцию диагностики.

В 1.6.96 нет `c3maindrift` и нет общего журнала каждой записи MAIN: квитанции DIRECT ограничены своими действиями, а Setup, Classic/старый L2TP, агент и ручной SSH не образуют с ними полного доказательства. Не доверяйте сохранившемуся эталону 1.6.97 после интервала под 1.6.96, даже если Apply не виден в истории. Перед возвратом на 1.6.97 **с `C3_REBUILD_ENABLED=true`** остановите и дождитесь всех прежних писателей панели и исключите параллельные ручные записи и восстановления. Сохраните проверенную резервную копию по [штатной процедуре](../panel-backup-restore.md).

Этот же сброс обязателен **до** ручного `mongorestore` даже из архива до 1.6.97: меняется целевая БД, в которой могли остаться эталоны. Для импорта используйте `resetSource = 'restore'`, для возврата после работы старой панели — `mode-disabled`. В `mongosh` через штатное аутентифицированное соединение подставьте точное имя **целевой БД панели** из проверенной конфигурации. На primary выполните один сброс без upsert. `_id` в `c3maindrift` у штатной записи — BSON **string**, не `ObjectId`; фильтр намеренно охватывает все строки и не меняет `_id`. `lastDrift` — история, не действующий эталон; при сбросе удаляются и эталон, и эта история:

```javascript
const panelDb = '<verified-panel-db>';
const resetSource = 'mode-disabled'; // Use 'restore' for a manual mongorestore.
db.getMongo().setReadPref('primary');
if (db.getName() !== panelDb || db.hello().isWritablePrimary !== true) {
    throw new Error('Wrong panel database or not the primary');
}
const rev = require('node:crypto').randomUUID();
const cleared = ['expected', 'basis', 'observationRevision', 'operationId', 'time', 'lastDrift'];
const r = db.getCollection('c3maindrift').updateMany({}, {
    $set: { revision: rev, status: 'unknown', source: resetSource },
    $unset: Object.fromEntries(cleared.map(field => [field, ''])),
}, { upsert: false, collation: { locale: 'simple' }, writeConcern: { w: 'majority', wtimeout: 10000 } });
const resetAcknowledged = r.acknowledged === true && Number.isSafeInteger(r.matchedCount) && r.matchedCount >= 0 &&
    r.matchedCount === r.modifiedCount && r.upsertedCount === 0;
if (!resetAcknowledged) throw new Error('MAIN drift reset unconfirmed');
function checkMainDriftReset() {
    if (!resetAcknowledged) throw new Error('MAIN drift reset unconfirmed');
    if (db.getName() !== panelDb || db.hello().isWritablePrimary !== true) {
        throw new Error('Wrong panel database or not the primary');
    }
    const check = db.runCommand({ find: 'c3maindrift', filter: {
        $or: [...cleared.map(field => ({ [field]: { $exists: true } })),
            { $expr: { $or: [{ $ne: ['$revision', rev] },
                { $ne: ['$status', 'unknown'] }, { $ne: ['$source', resetSource] }] } }],
    }, projection: { _id: 1 }, limit: 1, singleBatch: true, collation: { locale: 'simple' },
        readConcern: { level: 'majority' }, maxTimeMS: 5000 });
    if (check.ok !== 1 || check.cursor.firstBatch.length !== 0) throw new Error('MAIN drift reset readback failed');
}
checkMainDriftReset();
```

После успешного ручного импорта, пока все писатели по-прежнему остановлены, выполните только `checkMainDriftReset()` в той же сессии `mongosh`: проверяется ревизия исходного подтверждённого сброса. При ошибке записи, потерянном ответе или неполной сверке не начинайте импорт и не запускайте писателей; видимые строки не заменяют потерянное подтверждение записи. Сам запуск с выключенным флагом не доказывает, что сброс подтверждён. Ни штатный сброс, ни ручной не трогают профиль Xray, бизнес-коллекции или блокировки.
