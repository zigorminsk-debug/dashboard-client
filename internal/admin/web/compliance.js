'use strict';
// Отдельный раздел предварительной матрицы соответствия РБ.
// Источник: docs/COMPLIANCE-BELARUS-99Z.md. Не является юридическим заключением.
const complianceItems = [
["Идентификация и аутентификация","Частично","Локальные учётные записи, роли, PBKDF2, TOTP и отдельные ключи агентов присутствуют. Жизненный цикл учётных записей и MFA для всех удалённых администраторов не доказаны.","Проверить уникальность пользователей, создание и отзыв доступа, MFA, безопасное восстановление и протокол испытаний.","P1"],
["Разграничение доступа","Частично","Есть роли и тесты сокрытия секретов от роли просмотра. Полная матрица разрешений для всех API и административных действий не подтверждена.","Составить матрицу «роль × операция × данные» и проверить все маршруты, включая новые API.","P1"],
["Журналирование агентов","Частично","Есть настраиваемый срок; значение по умолчанию в этой ветке — 365 дней. Последний полученный журнал сохраняется атомарным JSON-снимком и загружается после перезапуска. Это ещё не append-only архив.","Сверить обязательные сроки для применимого класса ИС; реализовать ротацию, защиту целостности, резервирование и контроль пропусков.","P0"],
["Централизованное хранение журналов","Частично","Локальные снимки сохраняются, но централизованный append-only архив и защита от изменения администратором ОС не реализованы.","Спроектировать централизованное хранилище с контролем целостности, аудитом доступа, сроками хранения и тестами восстановления.","P0"],
["Полнота аудита","Частично","Есть локальные события агента и административный журнал. Единая утверждённая таксономия источников и событий не подтверждена.","Утвердить перечень событий: входы, ошибки аутентификации, изменения прав и настроек, экспорт, удаление, действия администраторов и сбои журналирования.","P0"],
["Защита журналов","Частично","Есть локальные ACL и защитные механизмы, но долговременный защищённый централизованный контур не реализован.","Защитить журналы от незаметного изменения и удаления, отдельно аудитировать доступ и контролировать целостность и время.","P0"],
["Защита хранимых данных","Частично","DPAPI и шифрование используются в отдельных сценариях; основная модель данных содержит обычные поля JSON.","Провести анализ угроз для данных, ACL, шифрования дисков и резервов, управления ключами и экспорта.","P1"],
["Резервное копирование","Частично","Есть экспорт и резервное копирование, включая шифрование в поддерживаемых режимах. Эксплуатационные доказательства не представлены.","Проверить шифрование, раздельное хранение ключей, ротацию, доступ, тесты восстановления и сроки удаления.","P1"],
["Сетевые каналы и GUI","Риск высокий","TLS и проверка отпечатка используются для ряда агентских каналов. GUI может слушать 0.0.0.0; ссылка запуска содержит токен в URL по HTTP.","До удалённого использования GUI обеспечить TLS с проверкой сертификата и исключить долговременный секрет из URL. До устранения ограничить доступ доверенной сетью или локальным интерфейсом.","P0"],
["Сессии и блокировка","Не подтверждено","Есть срок жизни cookie и сессии. Единая политика блокировки по бездействию и полный жизненный цикл сессий не доказаны.","Инвентаризировать сессии, задать inactivity timeout и абсолютный срок, отзыв и повторную аутентификацию для опасных операций.","P1"],
["Права субъектов персональных данных","Не подтверждено","В коде есть CRUD клиентов и контактов, но сквозной процесс исполнения запросов субъекта не подтверждён.","Описать и реализовать поиск, выгрузку, исправление, блокирование или удаление и учёт исполнения запросов.","P1"],
["Сроки хранения персональных данных","Не подтверждено","Есть срок для отдельных журналов; единой политики по категориям данных не найдено.","Установить сроки по целям и основаниям, автоматизировать удаление и обезличивание, документировать обязательные исключения.","P1"],
["Трансграничная передача","Не подтверждено","Есть внешние интеграции, включая Telegram, Google/FCM, GitHub и webhooks. Фактические потоки и правовые основания не подтверждены.","Составить карту потоков, категорий, стран и получателей; проверить основания, минимизировать payload и предусмотреть отключение интеграций.","P2"],
["Инциденты и уведомления","Частично","Есть технические средства обнаружения и журналирования инцидентов. Организационная процедура не подтверждена.","Утвердить процедуру реагирования, оценку нарушения ПД, ответственных и сроки уведомлений по применимому закону.","P2"],
["Документы и роли оператора","Вне кода","Документы оператора, договоры, поручения и назначение ответственных в репозитории не подтверждаются.","Определить оператора и уполномоченных лиц; подготовить политику ПД, локальные акты, договоры, инструкции и уведомления.","P2"],
["Класс ИС и аттестация","Вне кода","По одному репозиторию нельзя определить класс системы и статус аттестации.","Обследовать границы ИС, определить категории данных, субъектов и угрозы; установить применимость аттестации и выполнить необходимые процедуры.","P2"]
];
const cmpEsc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const cmpClass = s => s === "Есть" ? "ok" : s === "Риск высокий" ? "err" : s === "Частично" ? "warn" : "";
views.compliance = {
  mount() {
    const clientOptions = (Array.isArray(S.st?.clients) ? S.st.clients : []).filter(c => c && c.id && c.name).slice().sort((a,b) => String(a.name).localeCompare(String(b.name),"ru")).map(c => '<option value="' + cmpEsc(c.id) + '">' + cmpEsc(c.name) + '</option>').join("");
    setView('<div class="toolbar"><h1>⚖ Соответствие ОАЦ РБ</h1><span class="grow"></span><a class="btn" href="https://github.com/zigorminsk-debug/dashboard-client/blob/compliance-belarus-2027/docs/COMPLIANCE-BELARUS-99Z.md" target="_blank" rel="noopener">Открыть полный документ ↗</a></div>' +
      '<div class="card" style="border-left:4px solid var(--warn);margin-bottom:14px"><b>Предварительный технический аудит — не заключение о соответствии</b><div class="small muted" style="margin-top:5px">Матрица отражает только то, что удалось установить по исходному коду. «Не подтверждено» не означает, что мера отсутствует в организации. Для закрытия требований нужны нормативная ссылка, код или конфигурация, испытание и эксплуатационное доказательство.</div></div>' +
      '<div class="card" style="margin-bottom:14px"><h2>Индивидуальный аудит клиентов через главный агент</h2><div class="small muted">Отчёт строится отдельно по выбранному клиенту из его конфигурации и последних отчётов подключённых агентов. Команды на компьютеры не отправляются. Если доказательств нет, требование остаётся «Не подтверждено».</div><div class="row" style="gap:8px;margin-top:10px;flex-wrap:wrap"><select id="cmp-client" style="min-width:220px;flex:1"><option value="">Выберите клиента…</option>' + clientOptions + '</select><button class="btn primary" id="cmp-client-run">Аудит клиента</button><button class="btn" id="cmp-client-all">Аудит всех клиентов</button></div><div id="cmp-client-report" style="margin-top:12px"></div><div id="cmp-all-reports" style="margin-top:12px"></div></div>' +
      '<div class="card" style="margin-bottom:14px"><h2>Сетевой периметр и реестр ПО/СЗИ</h2><div class="small muted">Данные ведутся отдельно по выбранному клиенту. Записи о сертификатах автоматически имеют статус «не проверено»: подлинность, срок и область действия нужно сверить с официальным документом. Для SSH-сбора состояния и резервных копий RouterOS используйте существующую инвентаризацию узлов клиента: тип router, включённый параметр конфигурации по SSH (Cfg), тип mikrotik и отдельная ограниченная учётная запись. Этот сбор уже реализован в мониторинге маршрутизаторов; отчёт соответствия пока показывает только наличие настроенного узла и сохранённой копии.</div><div class="row" style="gap:8px;flex-wrap:wrap;margin:10px 0"><button class="btn" id="cmp-network-load">Загрузить данные клиента</button><a class="btn" id="cmp-network-export" href="#" target="_blank" rel="noopener">Экспорт Syslog</a></div><div id="cmp-network-state" class="small muted"></div><div class="grid" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px;margin-top:12px"><form id="cmp-device-form" class="card"><b>Добавить MikroTik / firewall</b><label class="small">Название</label><input name="name" required maxlength="120" placeholder="Основной маршрутизатор"><label class="small">IP-адрес источника Syslog</label><input name="address" required placeholder="192.168.10.1"><label class="small">Тип</label><select name="kind"><option value="mikrotik">MikroTik</option><option value="firewall">Firewall</option><option value="router">Маршрутизатор</option></select><label class="small">Модель</label><input name="model" placeholder="RB…"><label class="small">Версия RouterOS / ПО</label><input name="version" placeholder="7.x"><label class="small">Примечание</label><input name="notes" placeholder="Расположение / зона"><button class="btn primary" type="submit">Добавить устройство</button></form><form id="cmp-asset-form" class="card"><b>Добавить ПО / оборудование / СЗИ</b><label class="small">Категория</label><input name="category" required placeholder="Межсетевой экран / ОС / СКЗИ"><label class="small">Наименование и модель</label><input name="name" required placeholder="Точное название"><label class="small">Производитель</label><input name="manufacturer"><label class="small">Версия / редакция</label><input name="version"><label class="small">№ сертификата / заключения</label><input name="certificateNumber"><label class="small">Срок действия до</label><input name="certificateExpiry" type="date"><label class="small">Область применения</label><input name="scope"><label class="small">Ссылка на документ</label><input name="documentUrl" type="url" placeholder="https://…"><label class="small">Примечание</label><input name="notes"><button class="btn primary" type="submit">Добавить в реестр</button></form></div><div id="cmp-network-list" style="margin-top:12px"></div></div>' +
      '<div class="tiles" id="cmp-summary"></div><div class="toolbar"><input id="cmp-q" class="search" placeholder="Поиск по требованиям и действиям…" aria-label="Поиск по матрице"><div class="chips" id="cmp-filter"><span class="chip active" data-filter="all">Все</span><span class="chip" data-filter="P0">P0</span><span class="chip" data-filter="P1">P1</span><span class="chip" data-filter="P2">P2</span></div></div><div id="cmp-list"></div>' +
      '<div class="card" style="margin-top:14px"><h2>Нормативная база для юридической сверки</h2><ul class="small"><li>Закон Республики Беларусь от 07.05.2021 № 99-З «О защите персональных данных».</li><li>Приказ ОАЦ от 12.11.2021 № 195 о технической и криптографической защите персональных данных.</li><li>Приказ ОАЦ от 20.02.2020 № 66 с изменениями, включая приказ № 259 от 10.12.2024; действующую редакцию необходимо сверить перед утверждением проекта системы защиты.</li></ul><div class="row small" style="gap:14px;margin-top:8px"><a href="https://oac.gov.by/" target="_blank" rel="noopener">ОАЦ</a><a href="https://pravo.by/" target="_blank" rel="noopener">pravo.by</a><a href="https://cpd.by/" target="_blank" rel="noopener">НЦЗПД</a></div></div>');
    const clientSelect = $("#cmp-client");
    const clientReport = $("#cmp-client-report");
    const runClientAudit = async () => {
      const id = clientSelect && clientSelect.value;
      if (!id) { clientReport.innerHTML = '<div class="small muted">Сначала выберите клиента.</div>'; return; }
      const btn = $("#cmp-client-run");
      btn.disabled = true; btn.textContent = "Собираю данные…";
      clientReport.innerHTML = '<div class="small muted">Получаю снимок конфигурации и последние отчёты агентов с главного сервера…</div>';
      try {
        const r = await api("GET", "clients/" + encodeURIComponent(id) + "/compliance");
        const counts = {};
        (r.findings || []).forEach(x => counts[x.status] = (counts[x.status] || 0) + 1);
        clientReport.innerHTML = '<div class="row" style="gap:8px;flex-wrap:wrap;margin-bottom:10px"><span class="badge">' + cmpEsc(r.clientName) + '</span><span class="badge">Агентов: ' + r.agents + '</span><span class="badge">На связи: ' + r.onlineAgents + '</span><span class="badge">Главные агенты: ' + r.mainAgents + ' (на связи: ' + r.mainAgentsOnline + ')</span><span class="badge">Узлов: ' + r.hosts + '</span></div>' +
          '<div class="small muted">Сформирован: ' + cmpEsc(new Date(r.generatedAt).toLocaleString("ru-RU")) + '. ' + cmpEsc(r.source) + '</div>' +
          '<div class="tiles" style="margin:10px 0">' + Object.entries(counts).map(([k,v]) => '<div class="tile"><b>' + v + '</b><span>' + cmpEsc(k) + '</span></div>').join("") + '</div>' +
          (r.findings || []).map(x => '<details class="card" style="margin:7px 0"><summary style="cursor:pointer;display:flex;gap:8px;align-items:center;flex-wrap:wrap"><b style="flex:1;min-width:180px">' + cmpEsc(x.area) + '</b><span class="badge ' + cmpClass(x.status) + '">' + cmpEsc(x.status) + '</span><span class="badge">' + cmpEsc(x.priority) + '</span></summary><div style="margin-top:10px"><div class="small muted">Доказательства главного агента</div><div>' + cmpEsc(x.evidence) + '</div><div class="small muted" style="margin-top:9px">Путь устранения</div><div>' + cmpEsc(x.action) + '</div><div class="small muted" style="margin-top:9px">Нормативные источники</div><div class="row small" style="gap:12px;flex-wrap:wrap">' + (x.norms || []).map((u,i) => '<a href="' + cmpEsc(u) + '" target="_blank" rel="noopener">' + (i === 0 ? 'Закон № 99-З' : i === 1 ? 'Приказ ОАЦ № 195' : i === 2 ? 'Приказ ОАЦ № 66' : i === 3 ? 'ОАЦ' : 'НЦЗПД') + ' ↗</a>').join("") + '</div></div></details>').join("");
      } catch (e) {
        clientReport.innerHTML = '<div class="small" style="color:var(--err)">Не удалось сформировать отчёт: ' + cmpEsc(e.message || e) + '</div>';
      } finally {
        btn.disabled = false; btn.textContent = "Провести аудит";
      }
    };
    if ($("#cmp-client-run")) $("#cmp-client-run").onclick = runClientAudit;
    if ($("#cmp-client-all")) $("#cmp-client-all").onclick = async () => {
      const clients = (S.st?.clients || []).slice().sort((a,b) => a.name.localeCompare(b.name,"ru"));
      const target = $("#cmp-all-reports"), btn = $("#cmp-client-all");
      if (!clients.length) { target.innerHTML = '<div class="small muted">В системе нет зарегистрированных клиентов.</div>'; return; }
      btn.disabled = true; btn.textContent = "Аудитирую " + clients.length + " клиентов…";
      target.innerHTML = '<div class="small muted">Запрашиваю отдельные отчёты по всем клиентам у главного сервера…</div>';
      try {
        const results = await Promise.all(clients.map(async cl => {
          try { return await api("GET", "clients/" + encodeURIComponent(cl.id) + "/compliance"); }
          catch (e) { return {clientId:cl.id,clientName:cl.name,error:e.message || String(e)}; }
        }));
        target.innerHTML = results.map(r => {
          if (r.error) return '<details class="card" style="margin:7px 0"><summary><b>' + cmpEsc(r.clientName) + '</b> — ошибка</summary><div class="small" style="color:var(--err)">' + cmpEsc(r.error) + '</div></details>';
          const counts = {};
          (r.findings || []).forEach(x => counts[x.status] = (counts[x.status] || 0) + 1);
          return '<details class="card" style="margin:7px 0"><summary style="cursor:pointer;display:flex;gap:8px;align-items:center;flex-wrap:wrap"><b style="flex:1;min-width:160px">' + cmpEsc(r.clientName) + '</b><span class="badge">Агенты ' + r.agents + '</span><span class="badge">Relay ' + r.mainAgents + '</span><span class="badge">Узлы ' + r.hosts + '</span><span class="badge">' + (r.findings || []).length + ' требований</span></summary><div style="margin-top:10px">' +
            (r.findings || []).map(x => '<details style="padding:8px 0;border-top:1px solid var(--line)"><summary style="cursor:pointer;display:flex;gap:8px;flex-wrap:wrap"><b style="flex:1;min-width:150px">' + cmpEsc(x.area) + '</b><span class="badge ' + cmpClass(x.status) + '">' + cmpEsc(x.status) + '</span><span class="badge">' + cmpEsc(x.priority) + '</span></summary><div class="small" style="margin-top:8px"><b>Доказательства:</b> ' + cmpEsc(x.evidence) + '<br><b>Устранение:</b> ' + cmpEsc(x.action) + '<br><b>Нормативка:</b> ' + (x.norms || []).map((u,i) => '<a href="' + cmpEsc(u) + '" target="_blank" rel="noopener">' + (i===0?'Закон № 99-З':i===1?'Приказ № 195':i===2?'Приказ № 66':i===3?'ОАЦ':'НЦЗПД') + ' ↗</a>').join(' · ') + '</div></details>').join("") +
            '</div></details>';
        }).join("");
      } catch (e) {
        target.innerHTML = '<div class="small" style="color:var(--err)">' + cmpEsc(e.message || e) + '</div>';
      } finally { btn.disabled = false; btn.textContent = "Аудит всех клиентов"; }
    };
    const networkState = $("#cmp-network-state");
    const networkList = $("#cmp-network-list");
    const selectedClient = () => clientSelect && clientSelect.value;
    const loadNetworkAudit = async () => {
      const id = selectedClient();
      if (!id) { networkState.textContent = "Сначала выберите клиента."; return; }
      networkState.textContent = "Загружаю сетевые устройства, журналы и реестр…";
      try {
        const d = await api("GET", "clients/" + encodeURIComponent(id) + "/network-audit");
        $("#cmp-network-export").href = "api/clients/" + encodeURIComponent(id) + "/network-logs/export";
        const routers = (d.routers || []).map(x => '<div class="card" style="margin:6px 0"><b>' + cmpEsc(x.name) + '</b> · ' + cmpEsc(x.model || 'модель не получена') + ' · RouterOS ' + cmpEsc(x.version || 'версия не получена') + '<div class="small muted">Адрес: ' + cmpEsc(x.address || 'не указан') + '; резервная копия: ' + cmpEsc(x.lastBackup ? new Date(x.lastBackup).toLocaleString("ru-RU") : 'нет') + '; версий: ' + cmpEsc(x.configVersions || 0) + '</div><div class="small">' + cmpEsc(x.backupError || x.error || (x.configVersions ? 'Конфигурация сохранена; требуется экспертная проверка правил.' : 'Нет сохранённого экспорта конфигурации.')) + '</div></div>').join("");
        const devices = (d.networkDevices || []).map(x => '<div class="card" style="margin:6px 0"><b>' + cmpEsc(x.name) + '</b> · ' + cmpEsc(x.kind) + ' · ' + cmpEsc(x.address) + ' · ' + cmpEsc(x.model || '') + ' ' + cmpEsc(x.version || '') + '<button class="btn" data-cmp-del-device="' + cmpEsc(x.id) + '" style="float:right">Удалить</button></div>').join("");
        const assets = (d.assets || []).map(x => '<div class="card" style="margin:6px 0"><b>' + cmpEsc(x.category) + ': ' + cmpEsc(x.name) + '</b> · ' + cmpEsc(x.manufacturer || '') + ' ' + cmpEsc(x.version || '') + '<div class="small muted">Документ: ' + cmpEsc(x.certificateNumber || 'не указан') + '; срок: ' + cmpEsc(x.certificateExpiry || 'не указан') + '; статус: ' + cmpEsc(x.status) + '; проверка даты: ' + cmpEsc(x.certificateCheck || 'не проверено') + '</div><div class="small">' + cmpEsc(x.scope || '') + ' ' + (x.documentUrl ? '<a href="' + cmpEsc(x.documentUrl) + '" target="_blank" rel="noopener">Открыть документ ↗</a>' : '') + '<button class="btn" data-cmp-del-asset="' + cmpEsc(x.id) + '" style="float:right">Удалить</button></div></div>').join("");
        const logs = (d.networkLogs || []).slice(-30).reverse().map(x => '<div class="small" style="padding:5px;border-top:1px solid var(--line)">' + cmpEsc(new Date(x.receivedAt).toLocaleString("ru-RU")) + ' · ' + cmpEsc(x.sourceIp) + ' · ' + cmpEsc(x.message) + '</div>').join("");
        networkList.innerHTML = '<h3>SSH-аудит MikroTik (' + (d.routers || []).length + ')</h3>' + (routers || '<div class="small muted">Узлы с включённым SSH-аудитом RouterOS не найдены. Включите «Сбор конфигурации» в карточке узла.</div>') + '<h3>Устройства для приёма Syslog (' + (d.networkDevices || []).length + ')</h3>' + (devices || '<div class="small muted">Источники Syslog не зарегистрированы.</div>') + '<h3>Реестр ПО и оборудования (' + (d.assets || []).length + ')</h3>' + (assets || '<div class="small muted">Записей пока нет.</div>') + '<h3>Syslog (' + (d.networkLogs || []).length + ' событий; последние 30)</h3>' + (logs || '<div class="small muted">Событий пока нет.</div>');
        networkState.textContent = 'Syslog UDP: ' + (d.syslog && d.syslog.enabled ? 'включён на ' + d.syslog.listen : 'выключен (задайте ZENTRIX_SYSLOG_ADDR на главном сервере)') + '. ' + (d.networkLogs || []).length + ' событий в локальном кольцевом журнале.';
        $$("[data-cmp-del-device]").forEach(b => b.onclick = async () => { if (!confirm("Удалить сетевое устройство?")) return; await api("DELETE", "clients/" + encodeURIComponent(id) + "/network-devices/" + encodeURIComponent(b.dataset.cmpDelDevice)); loadNetworkAudit(); });
        $$("[data-cmp-del-asset]").forEach(b => b.onclick = async () => { if (!confirm("Удалить запись реестра?")) return; await api("DELETE", "clients/" + encodeURIComponent(id) + "/compliance-assets/" + encodeURIComponent(b.dataset.cmpDelAsset)); loadNetworkAudit(); });
      } catch (e) { networkState.textContent = "Ошибка загрузки: " + (e.message || e); }
    };
    if ($("#cmp-network-load")) $("#cmp-network-load").onclick = loadNetworkAudit;
    if ($("#cmp-device-form")) $("#cmp-device-form").onsubmit = async ev => {
      ev.preventDefault(); const id = selectedClient(); if (!id) { networkState.textContent = "Сначала выберите клиента."; return; }
      const f = new FormData(ev.currentTarget); const data = Object.fromEntries(f.entries());
      try { await api("POST", "clients/" + encodeURIComponent(id) + "/network-devices", data); ev.currentTarget.reset(); loadNetworkAudit(); }
      catch (e) { networkState.textContent = "Не удалось добавить устройство: " + (e.message || e); }
    };
    if ($("#cmp-asset-form")) $("#cmp-asset-form").onsubmit = async ev => {
      ev.preventDefault(); const id = selectedClient(); if (!id) { networkState.textContent = "Сначала выберите клиента."; return; }
      const f = new FormData(ev.currentTarget); const data = Object.fromEntries(f.entries());
      try { await api("POST", "clients/" + encodeURIComponent(id) + "/compliance-assets", data); ev.currentTarget.reset(); loadNetworkAudit(); }
      catch (e) { networkState.textContent = "Не удалось добавить запись: " + (e.message || e); }
    };
    if (clientSelect) clientSelect.addEventListener("change", loadNetworkAudit);
    let filter = "all";
    const render = () => {
      const q = ($("#cmp-q").value || "").trim().toLowerCase();
      const items = complianceItems.filter(x => (filter === "all" || x[4] === filter) && (!q || x.join(" ").toLowerCase().includes(q)));
      $("#cmp-list").innerHTML = items.length ? items.map(x => '<details class="card" style="margin-bottom:8px"><summary style="cursor:pointer;display:flex;align-items:center;gap:8px;flex-wrap:wrap"><b style="flex:1;min-width:180px">' + cmpEsc(x[0]) + '</b><span class="badge ' + cmpClass(x[1]) + '">' + cmpEsc(x[1]) + '</span><span class="badge">' + cmpEsc(x[4]) + '</span></summary><div style="margin-top:12px"><div class="small muted">Что установлено</div><div style="margin-top:4px">' + cmpEsc(x[2]) + '</div><div class="small muted" style="margin-top:12px">Что необходимо сделать</div><div style="margin-top:4px">' + cmpEsc(x[3]) + '</div></div></details>').join("") : '<div class="empty">По заданным условиям ничего не найдено.</div>';
    };
    const counts = {};
    complianceItems.forEach(x => counts[x[1]] = (counts[x[1]] || 0) + 1);
    const summary = [["Всего направлений",complianceItems.length,""],["Частично",counts["Частично"] || 0,"warn"],["Высокий риск",counts["Риск высокий"] || 0,"err"],["Не подтверждено",counts["Не подтверждено"] || 0,"warn"],["Вне кода",counts["Вне кода"] || 0,""]];
    $("#cmp-summary").innerHTML = summary.map(x => '<div class="tile ' + x[2] + '"><b>' + x[1] + '</b><span>' + x[0] + '</span></div>').join("");
    $("#cmp-q").oninput = render;
    $$("#cmp-filter .chip").forEach(el => el.onclick = () => { filter = el.dataset.filter; $$("#cmp-filter .chip").forEach(x => x.classList.toggle("active", x === el)); render(); });
    render();
  }
};
