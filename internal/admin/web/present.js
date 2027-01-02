// Презентация для потенциальных клиентов (1.0.305): /api/presentation.
// Данные — обезличенный JSON (presentation.go): вымышленные названия
// организаций, роли серверов вместо имён, виды проблем вместо текстов тревог.
// Здесь — только оформление: слайды 1600×900, переходы, счётчики, графики,
// описания видов угроз и сбоев. Клавиши: ← → Пробел PgUp PgDn Home End,
// F — полный экран, P — печать (каждый слайд — страница PDF).
(function () {
  'use strict';
  var el = document.getElementById('nm-pr-data');
  var deck = document.getElementById('pr-deck');
  if (!el || !deck) return;
  var P;
  try { P = JSON.parse(el.textContent); } catch (e) { return; }

  function h(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function n(v) { return Number(v || 0).toLocaleString('ru-RU'); }
  function pl(v, a, b, c) { var n10 = v % 10, n100 = v % 100; return n10 === 1 && n100 !== 11 ? a : n10 >= 2 && n10 <= 4 && (n100 < 12 || n100 > 14) ? b : c; }
  function mins(m) {
    if (m == null || m < 0) return '—';
    if (m < 1) return '< 1 мин';
    if (m < 60) return Math.round(m) + ' мин';
    if (m < 48 * 60) return (Math.round(m / 6) / 10).toLocaleString('ru-RU') + ' ч';
    return Math.round(m / 1440) + ' дн';
  }

  // ---------- иконки (линейные, 24×24) ----------
  var IC = {
    security: '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3z"/><path d="M9 12l2 2 4-4"/>',
    hardware: '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01M11 7.5h6M11 16.5h6"/>',
    software: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18M7 6.5h.01M10 6.5h.01M8 14l2 2-2 2M13 18h3"/>',
    backup: '<ellipse cx="12" cy="5.5" rx="8" ry="3"/><path d="M4 5.5v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6M4 11.5v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"/>',
    avail: '<path d="M3 12h4l3-7 4 14 3-7h4"/>',
    other: '<circle cx="12" cy="12" r="9"/><path d="M12 8v4M12 16h.01"/>',
    bell: '<path d="M6 8a6 6 0 1112 0c0 7 3 8 3 8H3s3-1 3-8"/><path d="M10 20a2 2 0 004 0"/>',
    chart: '<path d="M4 20V10M10 20V4M16 20v-7M21 20H3"/>',
    layers: '<path d="M12 3l9 5-9 5-9-5 9-5z"/><path d="M3 13l9 5 9-5"/>',
    globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/>',
    phone: '<path d="M5 4h4l2 5-2.5 1.5a11 11 0 005 5L15 13l5 2v4a2 2 0 01-2 2A16 16 0 013 6a2 2 0 012-2"/>',
    mail: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/>',
    pin: '<path d="M12 21s7-6.2 7-12a7 7 0 10-14 0c0 5.8 7 12 7 12z"/><circle cx="12" cy="9" r="2.5"/>',
    lock: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 018 0v4"/>',
    agent: '<rect x="4" y="3" width="16" height="12" rx="2"/><path d="M8 21h8M12 15v6M8 8l2 2-2 2M13 12h3"/>',
    doc: '<path d="M6 3h9l4 4v14H6z"/><path d="M14 3v5h5M9 13h7M9 17h5"/>'
  };
  function ic(k, c) { return '<div class="pr-ic" style="--c:' + c + '"><svg viewBox="0 0 24 24">' + (IC[k] || IC.other) + '</svg></div>'; }
  function svgI(k) { return '<svg viewBox="0 0 24 24">' + (IC[k] || '') + '</svg>'; }

  // ---------- разделы и описания ----------
  var G = {
    security: { c: '#ff4d5e', t: 'Угрозы и инциденты безопасности', short: 'Безопасность', h: 'Атаки не прекращаются <em>ни днём, ни ночью</em>',
      lead: 'Каждый сервер, доступный из интернета, ежедневно пытаются взломать. Zentrix CSL замечает подбор паролей, появление новых администраторов, подготовку шифровальщика и очистку журналов — и поднимает тревогу за минуты, а не после того, как файлы уже зашифрованы.',
      p: 'Подбор паролей, шифровальщики, новые администраторы, вредоносное поведение' },
    hardware: { c: '#ffb020', t: 'Отказы оборудования', short: 'Оборудование', h: 'Железо ломается <em>тихо</em>',
      lead: 'Диски, блоки питания, батареи RAID-контроллеров и вентиляторы предупреждают о неисправности заранее — если их слушать. Мы опрашиваем серверы через VMware ESXi, iDRAC, iLO и агентов и видим проблему до того, как она превратится в простой и потерю данных.',
      p: 'Диски и RAID, блоки питания, перегрев, память, ИБП' },
    software: { c: '#3aa0ff', t: 'Сбои ПО и ресурсов', short: 'ПО и ресурсы', h: 'Когда <em>«всё тормозит»</em> — у этого есть причина',
      lead: 'Переполненные диски, упавшие службы, ошибки 1С и SQL, синие экраны, перегрузка процессора и неустановленные обновления. Каждая тревога приходит с автоматически собранными фактами — инженер начинает решать проблему, а не искать её.',
      p: 'Службы, 1С и SQL, место на дисках, обновления, сбои Windows' },
    backup: { c: '#a07bff', t: 'Резервное копирование', short: 'Резервные копии', h: 'Бэкап нужен <em>один раз</em> — в день аварии',
      lead: 'Резервная копия, которая тихо перестала создаваться, обнаруживается обычно в самый неподходящий момент. Мы проверяем задания резервного копирования каждый день — и узнаём о сбое сразу, а не тогда, когда восстанавливать уже нечего.',
      p: 'Vinchin, резервные копии SQL, задания и ошибки копирования' },
    avail: { c: '#2ee8a5', t: 'Доступность и сеть', short: 'Доступность', h: 'Недоступность видна <em>сразу</em>',
      lead: 'Серверы, хосты виртуализации, сайты, роутеры и каналы связи проверяются круглосуточно. О сбое дежурный инженер узнаёт раньше, чем пользователи успевают позвонить.',
      p: 'Серверы на связи, ESXi и Hyper-V, сайты и порты, интернет-каналы' },
    other: { c: '#7b8ea3', t: 'Прочие события', short: 'Прочее', h: 'Прочие события', lead: '', p: 'Прочие проверки' }
  };
  var KD = {
    hwdisk: 'Массив работает на оставшихся дисках — ещё один отказ, и данные сервера потеряны. Мы видим это в момент отказа.',
    hwdiskw: 'Диск копит ошибки или исчерпал ресурс. Замена заранее — без простоя и аварийной закупки.',
    raidvol: 'Массив деградирован: сервер работает без запаса прочности.',
    raidvolw: 'Массив перестраивается или требует внимания — важно не пропустить следующий сигнал.',
    raidbat: 'Без батареи кэша контроллер замедляет запись, а при сбое питания возможна потеря данных.',
    raidwt: 'Кэш записи отключён — базы данных и 1С работают в разы медленнее.',
    raidctl: 'Неисправность самого RAID-контроллера — под угрозой все диски сервера.',
    raidtasks: 'Фоновые проверки массива не выполняются — скрытые ошибки дисков копятся незаметно.',
    hwblind: 'Состояние дисков за контроллером не передавалось — мы показали слепую зону и способ её закрыть.',
    smarttrend: 'Ошибки S.M.A.R.T. растут — диск деградирует. Тренд виден за недели до отказа.',
    ssdwear: 'SSD исчерпывает ресурс записи — пора планировать замену.',
    smart: 'Диск сообщает об ошибках чтения и переназначенных секторах.',
    disktemp: 'Перегрев дисков в разы сокращает срок их службы.',
    room: 'Жара в серверной: отказ кондиционера виден по датчикам серверов раньше, чем техника начнёт отключаться.',
    cpuerr: 'Аппаратные ошибки процессора — предвестник зависаний и порчи данных.',
    memerr: 'Ошибки оперативной памяти — причина «необъяснимых» сбоев и повреждения баз.',
    sel: 'Журнал iDRAC / iLO сообщил о неисправности оборудования.',
    psu: 'Отказ блока питания или потеря резервирования: следующий сбой — остановка сервера.',
    fan: 'Отказ вентилятора — шаг до перегрева.',
    hwsensor: 'Датчики сервера вышли за допустимые пределы.',
    ups: 'ИБП: работа от батарей, износ батарей, перегрузка.',
    evtdisk: 'Windows фиксирует ошибки чтения и записи диска.',
    hwoffline: 'Нет данных от iDRAC, iLO или ESXi — контроль оборудования восстановлен по тревоге.',
    hwconn: 'Связь с контроллером управления сервера нарушена.',
    datastore: 'Хранилище VMware недоступно — виртуальные машины под угрозой.',
    snapshot: 'Забытые снимки ВМ растут, съедают хранилище и замедляют работу.',
    forecast: 'Диск заполнится через несколько дней — предупреждаем заранее, пока есть время.',
    diskspace: 'Место заканчивается — базы, почта и 1С остановятся первыми.',
    offline: 'Сервер перестал выходить на связь.',
    hostdown: 'Недоступен сайт, роутер, виртуальная машина или порт сервиса.',
    esxidown: 'Хост VMware ESXi недоступен — вместе с ним все его виртуальные машины.',
    hvdown: 'Хост Hyper-V недоступен — вместе с ним все его виртуальные машины.',
    hyperv: 'Сбои виртуальных машин и реплик Hyper-V.',
    isp: 'Потери и задержки в канале интернета — с цифрами для претензии провайдеру.',
    snmp: 'Сетевое оборудование сообщило о проблеме по SNMP.',
    svccheck: 'Проверка сервиса узла не прошла.',
    backup: 'Копия не создана или завершилась с ошибкой. Без проверенного бэкапа любая авария становится катастрофой.',
    sqlbackup: 'Резервные копии баз SQL не создаются по расписанию.',
    cpu: 'Процессор перегружен — пользователи ждут, работа стоит.',
    mem: 'Не хватает оперативной памяти — сервер уходит в медленный файл подкачки.',
    services: 'Остановилась или упала служба Windows.',
    events: 'Синие экраны, внезапные перезагрузки, падения программ.',
    apps: 'Сбои 1С и SQL: блокировки, ошибки, падения рабочих процессов.',
    updates: 'Обновления Windows не устанавливаются — уязвимости остаются открытыми.',
    software: 'Запрещённые программы и проблемы активации.',
    cert: 'Истекающий сертификат или домен — сайт или почта перестанут работать в один день.',
    security: 'Подбор паролей, новые учётные записи и администраторы, файлы-приманки, очистка журналов, удаление теневых копий.',
    threats: 'Майнеры, кража паролей, закрепление в автозагрузке, сканирование сети, массовое шифрование файлов.',
    av: 'Антивирус выключен или обнаружил угрозу на сервере.'
  };
  // ---------- причина → последствие (1.0.306) ----------
  // «Везде в презентации должна быть причинно-следственная связь, о том что
  // маленький сбой или уязвимость могут привести к серьёзным последствиям».
  var CH = {
    security: ['Слабый пароль или открытый RDP', 'подбор за одну ночь', 'вход злоумышленника', 'шифрование серверов и бэкапов', 'простой неделями и выкуп'],
    hardware: ['Один диск копит ошибки', 'отказ без запаса прочности', 'второй отказ в массиве', 'сервер не загружается', 'потеря данных и дни простоя'],
    software: ['Диск заполнился на 1%', 'база 1С не может записать', 'ошибки и блокировки', 'учёт и отгрузки стоят', 'сорванные сроки и штрафы'],
    backup: ['Задание копирования тихо упало', 'копий нет неделями', 'авария или шифрование', 'восстанавливать нечего', 'данные потеряны навсегда'],
    avail: ['Сбой ночью', 'никто не заметил', 'утром офис без сервера', 'все сотрудники простаивают', 'потерянный рабочий день'],
    other: ['Мелкая неполадка', 'не замечена', 'накапливается', 'авария']
  };
  var KC = {
    hwdisk: 'второй отказ — потеря всех данных сервера', hwdiskw: 'внезапный отказ диска и аварийная замена', raidvol: 'следующий отказ диска — сервер не загрузится',
    raidvolw: 'массив без запаса прочности в самый нагруженный момент', raidbat: 'потеря данных из кэша при отключении питания', raidwt: '1С и базы в разы медленнее — сотрудники ждут',
    raidctl: 'остановка сервера целиком', raidtasks: 'скрытые ошибки всплывут при восстановлении массива', smarttrend: 'внезапный отказ диска с потерей данных', smart: 'внезапный отказ диска с потерей данных',
    ssdwear: 'SSD переходит в «только чтение» — сервер встаёт', disktemp: 'ускоренный износ и отказ дисков', room: 'перегрев и отключение всех серверов сразу',
    cpuerr: 'зависания и порча данных', memerr: 'синие экраны и испорченные базы 1С', psu: 'отказ второго блока — внезапное выключение и повреждение баз',
    fan: 'перегрев и аварийное выключение', hwsensor: 'аварийное выключение сервера', ups: 'отключение серверов при первом скачке питания', evtdisk: 'повреждение файлов и баз',
    datastore: 'остановка всех виртуальных машин хоста', snapshot: 'хранилище переполнится — встанут все ВМ', forecast: 'остановка 1С, SQL и почты из-за нехватки места',
    diskspace: 'остановка 1С, SQL и почты', offline: 'простой, пока сбой не заметят', hostdown: 'клиенты и сотрудники без сервиса', esxidown: 'все виртуальные машины хоста недоступны',
    hvdown: 'все виртуальные машины хоста недоступны', hyperv: 'реплика не спасёт при аварии', isp: 'офис без связи и облачных сервисов', backup: 'после аварии восстанавливать нечего',
    sqlbackup: 'базы восстановятся только на дату последней копии', cpu: 'зависания 1С и терминального сервера', mem: 'медленная работа и падения служб', services: 'остановка работы пользователей',
    events: 'потерянные документы и простои', apps: 'остановка учёта', updates: 'взлом через известную уязвимость', software: 'штрафы и уязвимые программы',
    cert: 'сайт и почта перестают работать в один день',
    'sec:brute': 'вход злоумышленника и шифрование серверов', 'sec:breach': 'злоумышленник уже внутри — шифрование в ближайшие часы',
    'sec:ransom': 'зашифрованы общие папки и базы, требование выкупа', 'sec:admin': 'полный контроль над доменом у постороннего',
    'sec:account': 'скрытый вход в обход паролей сотрудников', 'sec:logclear': 'следы взлома уничтожены — расследовать нечего',
    'sec:shadows': 'после шифрования не из чего восстановиться', 'sec:malware': 'кража паролей, данных и шифрование сети',
    'sec:av': 'заражение распространяется по сети', 'sec:anomaly': 'незаметная утечка данных', 'sec:lockout': 'сотрудники не могут войти в систему',
    'sec:tasks': 'вредоносная программа закрепилась и переживает перезагрузки', 'sec:share': 'утечка или порча документов', security: 'шифрование серверов и выкуп', threats: 'кража паролей и шифрование', av: 'заражение распространяется по сети'
  };
  function cq(kind, group) {
    if (KC[kind]) return KC[kind];
    if (String(kind).indexOf('sec:') === 0 || group === 'security') return 'шифрование серверов и резервных копий, простой неделями';
    var c = CH[group] || CH.other; return c[c.length - 1];
  }
  function chainHTML(steps, pos) {
    return '<div class="pr-chain' + (pos ? ' pos' : '') + '"><span class="lbl">' + (pos ? 'Как мы обрываем цепочку' : 'Цепочка последствий') + '</span>' + steps.map(function (st, i) {
      return '<span class="st' + (i === steps.length - 1 ? ' end' : '') + '" style="animation-delay:' + (.25 + i * .12).toFixed(2) + 's">' + h(st) + '</span>';
    }).join('<span class="ar">→</span>') + '</div>';
  }
  function splitWhy(w) { return String(w || '').split('→').map(function (x) { return x.trim().replace(/[.;]+$/, ''); }).filter(Boolean); }
  // сноски: обстановка с угрозами на момент выгрузки (threatfeed.go)
  var TH = P.threat || {}, FN = TH.foots || [];
  function ref(i) { return i < FN.length ? '<sup class="pr-ref">' + (i + 1) + '</sup>' : ''; }
  function fnLine(i) {
    var f = FN[i]; if (!f) return '';
    var link = f.link ? '<a href="' + h(f.link) + '" target="_blank" rel="noopener noreferrer">' + h(f.site) + '</a>' : h(f.site);
    return '<div class="pr-fnl"><sup>' + (i + 1) + '</sup>' + h(f.src) + ', ' + h(f.date) + ': «' + h(f.title) + '» — ' + link + '</div>';
  }
  // к каждому слайду — подходящая по теме свежая публикация (номер в FN);
  // сначала по ключевым словам, затем любая ещё не использованная
  var FNG = {}, fnUsed = {};
  [['attack', /парол|RDP|подбор|брутфорс|учётн|фишинг|мошенн/i], ['vuln', /уязвим|CVE|эксплойт|эксплуатир|патч|обновлен|zero|0-day/i],
    ['security', /шифров|вымогат|ransom|взлом|атак|троян|бэкдор|стилер|вредонос/i], ['backup', /шифров|вымогат|резервн|бэкап|утечк|данн/i],
    ['software', /уязвим|обновлен|приложен|программ|Windows|Office|браузер/i], ['hardware', /встраива|физическ|оборудован|прошивк|BIOS|UEFI|устройств/i],
    ['avail', /DDoS|недоступ|сбой|отключ|инфраструктур/i]].forEach(function (t) {
    var pick = -1;
    FN.forEach(function (f, i) { if (pick < 0 && !fnUsed[i] && t[1].test(f.title)) pick = i; });
    if (pick < 0) FN.forEach(function (f, i) { if (pick < 0 && !fnUsed[i]) pick = i; });
    if (pick >= 0) { FNG[t[0]] = pick; fnUsed[pick] = 1; }
  });
  function kd(id) { id = id || ''; return KD[id] || (P.kindDesc || {})[id] || (id.indexOf('cat:') === 0 ? 'Проверка из набора правил мониторинга.' : ''); }

  // ---------- общее: шапка, подвал ----------
  var pr = P.provider || {}, dv = P.dev || {};
  // логотип: в скачанном HTML-файле — data:-адрес (файл не ходит к панели)
  var LOGO = P.logo || '/favicon.png';
  var prTitle = pr.legal ? (pr.name && pr.legal.indexOf(pr.name) < 0 ? pr.legal + ' (' + pr.name + ')' : pr.legal) : (pr.name || dv.Name || '');
  var sameAsDev = !pr.name || pr.name === dv.Name || pr.legal === dv.Group;
  function contacts(o) {
    var r = [];
    if (o.phone) r.push('тел. ' + o.phone);
    if (o.email) r.push(o.email);
    if (o.site) r.push(o.site);
    return r;
  }
  var devLine = (dv.Group || '') + (dv.Name ? ' (' + dv.Name + ')' : '') + ', ' + (dv.Address || '') + ', тел. ' + (dv.Phone || '') + ' · ' + (dv.Email || '') + ' · ' + (dv.Site || '');
  var footL = sameAsDev
    ? '<b>Zentrix CSL</b> — круглосуточный мониторинг и защита ИТ-инфраструктуры. Разработчик и исполнитель: ' + h(devLine)
    : '<b>' + h(prTitle) + '</b>' + (contacts(pr).length ? ' · ' + h(contacts(pr).join(' · ')) : '') + (pr.address ? ' · ' + h(pr.address) : '') +
      '<br>Программный комплекс <b>Zentrix CSL</b>. Разработчик: ' + h(devLine);
  var slides = [];
  // opts.chain — цепочка «причина → последствие» внизу слайда, opts.pos —
  // «как мы её обрываем», opts.fn — номера сносок (FN), opts.note — строка в полосе
  function add(cls, inner, opts) { opts = opts || {}; slides.push({ cls: cls, inner: inner, top: opts.top || '', chain: opts.chain, pos: opts.pos, fn: opts.fn || [], note: opts.note || '' }); }
  // «за 90 дней» вместо сокращения «90 дн.» — без двойной точки в конце фразы
  function per() {
    var d = +P.days || 0;
    if (d === 7) return 'неделю';
    if (d === 30) return 'месяц';
    if (d === 365) return 'год';
    return d ? d + ' ' + pl(d, 'день', 'дня', 'дней') : h(P.period);
  }
  function top(t) { return '<div class="pr-top"><b>Zentrix CSL</b><span>' + h(t) + '</span><span class="ln"></span><span>' + h(P.period) + ' · ' + h(P.range) + '</span></div>'; }

  // ---------- 1. титульный ----------
  (function () {
    // созвездие узлов (детерминированное)
    var seed = 7, pts = [], s = '';
    function rnd() { seed = (seed * 9301 + 49297) % 233280; return seed / 233280; }
    for (var i = 0; i < 46; i++) pts.push([90 + rnd() * 800, 90 + rnd() * 800]);
    pts.forEach(function (p, i) {
      var d = pts.map(function (q, j) { return [j, (p[0] - q[0]) * (p[0] - q[0]) + (p[1] - q[1]) * (p[1] - q[1])]; }).sort(function (a, b) { return a[1] - b[1]; });
      for (var k = 1; k <= 3; k++) { var q = pts[d[k][0]]; if (d[k][0] > i) s += '<line x1="' + p[0].toFixed(0) + '" y1="' + p[1].toFixed(0) + '" x2="' + q[0].toFixed(0) + '" y2="' + q[1].toFixed(0) + '"/>'; }
    });
    pts.forEach(function (p, i) {
      var cls = i % 11 === 3 ? 'bad' : i % 5 === 1 ? 'hot' : '';
      s += '<circle cx="' + p[0].toFixed(0) + '" cy="' + p[1].toFixed(0) + '" r="' + (cls ? 5 : 2.6) + '" class="' + cls + '" style="animation-delay:' + (i * 0.17).toFixed(2) + 's"/>';
    });
    var co = '<div class="pr-card glow pr-co pr-ap" style="animation-delay:.35s"><div class="lbl">Ваш партнёр по ИТ-безопасности</div><div class="t">' + h(prTitle) + '</div><div class="r">' +
      (pr.phone ? '<span>' + svgI('phone') + h(pr.phone) + '</span>' : '') + (pr.email ? '<span>' + svgI('mail') + h(pr.email) + '</span>' : '') +
      (pr.site ? '<span>' + svgI('globe') + h(pr.site) + '</span>' : '') + (pr.address ? '<span>' + svgI('pin') + h(pr.address) + '</span>' : '') + '</div></div>';
    var dev = '<div class="pr-card pr-dev pr-ap" style="animation-delay:.5s"><div class="lbl">Разработчик Zentrix CSL</div><b>' + h(dv.Name) + '</b><div>' + h(dv.Group) + '</div><div>' + h(dv.Address) + '</div><div>тел. ' + h(dv.Phone) + ' · ' + h(dv.Email) + ' · ' + h(dv.Site) + '</div></div>';
    add('pr-cover', '<svg class="pr-net" viewBox="0 0 980 980">' + s + '</svg><div class="pr-in">' +
      '<div class="pr-brand pr-ap"><img src="' + h(LOGO) + '" alt=""><span>Zentrix <b>CSL</b><small>мониторинг и защита 24/7</small></span></div>' +
      '<h1 class="pr-h pr-ap" style="animation-delay:.12s">Мы видим проблемы <em>раньше</em>, чем их заметит ваш бизнес</h1>' +
      '<p class="pr-lead pr-ap" style="animation-delay:.22s">Обзор реальных событий в инфраструктуре организаций, которые мы обслуживаем: угрозы, инциденты, отказы оборудования и ПО за ' + per() + ' (' + h(P.range) + ').</p>' +
      '<div class="pr-contact">' + co + dev + '</div>' +
      '<div class="pr-note pr-ap" style="animation-delay:.65s">' + svgI('lock') + 'Названия организаций изменены, имена серверов и адреса скрыты — данные наших клиентов конфиденциальны.</div></div>',
      { chain: ['Маленький сбой или уязвимость', 'никто не заметил вовремя', 'цепочка последствий', 'остановка бизнеса и потеря данных'] });
  })();

  // ---------- 2. в цифрах ----------
  var night = P.total ? Math.round(P.react.night * 100 / P.total) : 0;
  function num(v, label, small, c, delay, suffix) {
    return '<div class="pr-num pr-ap" style="--c:' + c + ';animation-delay:' + delay + 's"><b data-count="' + v + '"' + (suffix ? ' data-suf="' + h(suffix) + '"' : '') + '>' + n(v) + (suffix || '') + '</b><span>' + h(label) + '</span>' + (small ? '<small>' + h(small) + '</small>' : '') + '</div>';
  }
  add('', top('В цифрах') + '<div class="pr-in"><div class="pr-kick">Масштаб</div><h2 class="pr-h">Круглосуточно, <em>без выходных</em></h2>' +
    '<p class="pr-lead">Все цифры — из журнала событий Zentrix CSL за ' + per() + '. Ничего не округлено «для красоты».</p>' +
    (function () {
      // верхний ряд — масштаб инфраструктуры; пустые показатели не выводим,
      // чтобы на слайде не было «0 рабочих станций»
      var sec = P.sec || {}, c = [
        [P.orgs, pl(P.orgs, 'организация', 'организации', 'организаций') + ' на обслуживании', '', '#2ee8a5'],
        [P.servers + P.hw, 'серверов под наблюдением', P.hw ? 'из них ' + n(P.hw) + ' — контроль оборудования (ESXi, iDRAC, iLO)' : '', '#3aa0ff'],
        [P.pcs, 'рабочих станций с агентом', '', '#8fd8ff'],
        [P.vms, 'виртуальных машин', '', '#a07bff'],
        [P.hosts, 'сетевых узлов', 'сайты, роутеры, камеры, NAS', '#7fe3c4'],
        [sec.attackers, pl(sec.attackers || 0, 'атакующий адрес', 'атакующих адреса', 'атакующих адресов'), 'подбор паролей, отражён и заблокирован', '#ff7a59']
      ].filter(function (x, k) { return k < 2 || x[0] > 0; }).slice(0, 4);
      return '<div class="pr-nums" style="grid-template-columns:repeat(' + c.length + ',1fr)">' + c.map(function (x, k) { return num(x[0] || 0, x[1], x[2], x[3], .05 + k * .05); }).join('') + '</div>';
    })() +
    '<div class="pr-nums" style="margin-top:22px">' +
    num(P.total, pl(P.total, 'событие выявлено', 'события выявлено', 'событий выявлено'), 'каждое — тревога дежурному инженеру', '#ffb020', .25) +
    num(P.crit, 'критичных', P.total ? Math.round(P.crit * 100 / P.total) + '% от всех событий' : '', '#ff4d5e', .3) +
    num(P.hours, 'часов непрерывного наблюдения', 'проверки — каждую минуту', '#2ee8a5', .35) +
    num(night, 'событий — ночью и в выходные', 'когда в офисе никого нет', '#c86bff', .4, '%') +
    '</div></div>', { chain: ['Событие ночью или в выходной', 'в офисе никого нет', 'к утру проблема выросла', 'авария в начале рабочего дня'] });

  // ---------- обстановка на момент выгрузки (1.0.306) ----------
  // заголовки Securelist / блога «Лаборатории Касперского» / Anti-Malware.ru и
  // каталог CISA KEV — сервер панели загружает их при открытии презентации
  (function () {
    var k = TH.kev || {};
    if (TH.off || (!FN.length && !k.total)) return;
    var left = k.total ? '<div class="pr-stats" style="grid-template-columns:1fr 1fr">' +
      '<div class="pr-stat pr-ap" style="--c:#ff4d5e"><b data-count="' + (k.added || 0) + '">' + n(k.added) + '</b><span>' + pl(k.added || 0, 'уязвимость', 'уязвимости', 'уязвимостей') + ' за 30 дней признаны эксплуатируемыми — их уже используют в атаках</span></div>' +
      '<div class="pr-stat pr-ap" style="--c:#c86bff;animation-delay:.08s"><b data-count="' + (k.ransom || 0) + '">' + n(k.ransom) + '</b><span>из них — в атаках шифровальщиков</span></div>' +
      '<div class="pr-stat pr-ap" style="--c:#3aa0ff;animation-delay:.16s;grid-column:span 2"><b data-count="' + (k.ms || 0) + '">' + n(k.ms) + '</b><span>в продуктах Microsoft — Windows, Exchange, Office: то, что стоит почти в каждом офисе</span></div></div>' +
      ((k.vendors || []).length ? '<div class="pr-sub" style="margin-top:20px">Чьи продукты атакуют чаще (30 дней)</div><div class="pr-mini">' + k.vendors.slice(0, 5).map(function (r, i) {
        return '<div class="r pr-ap" style="animation-delay:' + (.2 + i * .05) + 's"><code>' + h(r.title) + '</code><div class="tr"><span style="width:' + Math.max(4, r.n * 100 / k.vendors[0].n) + '%"></span></div><b>' + n(r.n) + '</b></div>';
      }).join('') + '</div>' : '') +
      '<div class="pr-src">CISA, каталог Known Exploited Vulnerabilities' + (k.ver ? ' (версия ' + h(k.ver) + ')' : '') + (k.at ? ', получен ' + h(k.at) : '') + (k.offline ? ' — последняя удачная загрузка' : '') + '</div>' : '';
    var news = FN.slice(0, 5).map(function (f, i) {
      return '<div class="pr-news pr-ap" style="animation-delay:' + (.15 + i * .07) + 's"><div class="no">' + (i + 1) + '</div><div><div class="src">' + h(f.src) + ' · ' + h(f.date) + (f.fresh ? '' : ' · из кэша') + '</div>' +
        '<div class="t">' + (f.link ? '<a href="' + h(f.link) + '" target="_blank" rel="noopener noreferrer">' + h(f.title) + '</a>' : h(f.title)) + '</div></div></div>';
    }).join('');
    add('', top('Обстановка сейчас') + '<div class="pr-in"><div class="pr-kick" style="--c:#ff4d5e">На момент выгрузки · ' + h(TH.at || '') + '</div><h2 class="pr-h" style="--c:#ff4d5e;font-size:52px">Угрозы не ждут: <em>что происходит прямо сейчас</em></h2>' +
      '<div class="pr-row" style="margin-top:18px;gap:40px;flex:1;min-height:0">' + (left ? '<div style="width:560px;flex:0 0 560px">' + left + '</div>' : '') +
      '<div class="pr-grow"><div class="pr-sub">Свежие публикации «Лаборатории Касперского» и отраслевых изданий</div>' + (news || '<div style="color:var(--mut)">Ленты новостей сейчас недоступны.</div>') + '</div></div></div>',
      { chain: ['Опубликована уязвимость', 'через дни — готовый эксплойт', 'боты сканируют весь интернет', 'непропатченный сервер взломан'],
        note: 'Заголовки и ссылки — с сайтов источников в момент выгрузки презентации (' + h(TH.at || '') + '); цифры CISA — по открытому каталогу cisa.gov.' });
  })();

  // ---------- 3. хроника ----------
  var groups = P.groups || [];
  var GID = groups.map(function (g) { return g.id; });
  (function () {
    var tl = P.timeline || [], max = 0;
    tl.forEach(function (b) { var s = 0; GID.forEach(function (g) { s += b.by[g] || 0; }); b.sum = s; if (s > max) max = s; });
    var W = 1408, H = 400, L = 40, B = 34, T = 10, cnt = tl.length || 1, gw = (W - L) / cnt, bw = Math.max(3, Math.min(42, gw * .66));
    // «круглый» шаг сетки (1, 2, 5 × 10ⁿ), чтобы на оси были 10/20/30, а не 13/25/38
    var step = (function () { var r = Math.max(1, max) / 5, p = Math.pow(10, Math.floor(Math.log10(r))), m = r / p; return Math.max(1, (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p); })();
    var lines = Math.max(1, Math.ceil(Math.max(1, max) / step)), topV = step * lines;
    var s = '<svg class="pr-svg" viewBox="0 0 ' + W + ' ' + H + '"><defs>' + GID.map(function (g) {
      return '<linearGradient id="pg-' + g + '" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="' + G[g].c + '"/><stop offset="1" stop-color="' + G[g].c + '" stop-opacity=".55"/></linearGradient>';
    }).join('') + '</defs>';
    for (var i = 0; i <= lines; i++) { var y = T + (H - B - T) * (1 - i / lines); s += '<line class="gl" x1="' + L + '" x2="' + W + '" y1="' + y + '" y2="' + y + '"/><text class="ax" x="' + (L - 10) + '" y="' + (y + 5) + '" text-anchor="end">' + n(step * i) + '</text>'; }
    var every = Math.ceil(cnt / 15);
    tl.forEach(function (b, i) {
      var x = L + gw * i + (gw - bw) / 2, y0 = H - B, parts = '';
      GID.forEach(function (g) {
        var v = b.by[g]; if (!v) return;
        var hh = (H - B - T) * v / topV; y0 -= hh;
        parts += '<rect x="' + x.toFixed(1) + '" y="' + y0.toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + Math.max(1, hh - 1.5).toFixed(1) + '" rx="' + Math.min(4, bw / 4) + '" fill="url(#pg-' + g + ')"/>';
      });
      s += '<g class="pr-bar" style="animation-delay:' + (i * 18) + 'ms">' + parts + '</g>';
      if (i % every === 0) s += '<text class="ax" x="' + (L + gw * i + gw / 2) + '" y="' + (H - 8) + '" text-anchor="middle">' + h(b.label) + '</text>';
    });
    s += '</svg>';
    var leg = groups.map(function (g) { return '<span><i style="background:' + G[g.id].c + '"></i>' + h(G[g.id].short) + '<b>' + n(g.n) + '</b></span>'; }).join('');
    add('', top('Хроника') + '<div class="pr-in"><div class="pr-kick">Хроника периода</div><h2 class="pr-h">Каждый день что-то <em>идёт не так</em></h2>' +
      '<p class="pr-lead">' + (P.total ? n(P.total) + ' ' + pl(P.total, 'событие', 'события', 'событий') + ' за ' + per() + ' — в среднем ' + (Math.round(P.total * 10 / Math.max(1, P.days)) / 10).toLocaleString('ru-RU') + ' в день. Большинство из них пользователи так и не заметили: проблему решали до того, как она становилась простоем.' : 'За выбранный период событий не было — инфраструктура работала стабильно.') + '</p>' +
      '<div class="pr-chart">' + (P.total ? s : '') + '<div class="pr-legend">' + leg + '</div></div></div>',
      { chain: ['Ежедневные мелкие сбои', 'без мониторинга их не видно', 'они складываются', 'однажды всё останавливается'] });
  })();

  // ---------- 4. обзор разделов ----------
  (function () {
    var order = ['security', 'hardware', 'software', 'backup', 'avail'];
    var by = {}; groups.forEach(function (g) { by[g.id] = g; });
    var tiles = order.map(function (id, i) {
      var g = by[id] || { n: 0, crit: 0, orgs: 0 }, d = G[id];
      return '<div class="pr-g pr-ap" style="--c:' + d.c + ';animation-delay:' + (i * .08) + 's">' + ic(id, d.c) + '<h3>' + h(d.t) + '</h3><p>' + h(d.p) + '</p>' +
        '<b class="big" data-count="' + g.n + '">' + n(g.n) + '</b><div class="sub">' + pl(g.n, 'событие', 'события', 'событий') + (g.crit ? ' · <em>' + n(g.crit) + ' крит.</em>' : '') + '<br>у ' + n(g.orgs) + ' ' + pl(g.orgs, 'организации', 'организаций', 'организаций') + '</div><div class="cq">Если пропустить: ' + h((CH[id] || CH.other).slice(-1)[0]) + '</div></div>';
    }).join('');
    add('', top('Обзор') + '<div class="pr-in"><div class="pr-kick">Что мы находим</div><h2 class="pr-h">Пять фронтов, <em>одна система</em></h2>' +
      '<p class="pr-lead">Безопасность, оборудование, программы, резервные копии и доступность — в одной панели, с одним дежурным и одной историей событий.</p><div class="pr-groups">' + tiles + '</div></div>',
      { chain: ['Сбой на любом из пяти фронтов', 'затрагивает остальные', 'сервер, данные и люди', 'остановка бизнеса'] });
  })();

  // ---------- разделы ----------
  var cases = P.cases || [];
  function kindsHTML(g, c) {
    var ks = (g.kinds || []).slice(0, 6), mx = ks.length ? ks[0].n : 1;
    return '<div class="pr-kinds">' + ks.map(function (k, i) {
      return '<div class="pr-k pr-ap" style="--c:' + c + ';animation-delay:' + (.1 + i * .07) + 's"><div class="t">' + h(k.title) + '</div><div class="v">' + n(k.n) + '</div>' +
        '<div class="tr"><span style="width:' + Math.max(3, k.n * 100 / mx) + '%;animation-delay:' + (.2 + i * .07) + 's"></span></div><div class="d">' + h(kd(k.id)) + ' <span class="cqi">— ' + h(cq(k.id, g.id)) + '</span>' +
        (k.orgs > 1 ? ' У ' + n(k.orgs) + ' организаций.' : '') + '</div></div>';
    }).join('') + '</div>';
  }
  function caseHTML(c, i) {
    var d = G[c.group] || G.other;
    var st = '<div><b>' + mins(c.ack) + '</b>реакция дежурного</div><div><b>' + (c.dur >= 0 ? mins(c.dur) : 'в работе') + '</b>' + (c.dur >= 0 ? 'до устранения' : 'на момент отчёта') + '</div>';
    return '<div class="pr-case pr-ap" style="--c:' + d.c + ';animation-delay:' + (.1 + i * .08) + 's"><div class="o">' + h(c.org) + ' · ' + h(c.sector) +
      '<span class="sv' + (c.sev === 'critical' ? '' : ' w') + '">' + (c.sev === 'critical' ? 'критично' : 'важно') + '</span></div>' +
      '<h4>' + h(c.title) + '</h4><div class="m">' + h(c.role) + ' · ' + h(c.when) + (c.night ? ' · <span class="night">ночь / выходной</span>' : '') + '</div>' +
      '<div class="m" style="color:var(--mut);margin-top:6px;font-size:14px">' + h(kd(c.kind)) + '</div><div class="cq">Если бы не заметили: <b>' + h(cq(c.kind, c.group)) + '</b></div><div class="st">' + st + '</div></div>';
  }
  function groupSlides(id) {
    var g = groups.filter(function (x) { return x.id === id; })[0];
    var d = G[id];
    if (!g && !(id === 'security' && P.sec && P.sec.attackers)) return;
    g = g || { n: 0, crit: 0, orgs: 0, kinds: [] };
    var stats = '<div class="pr-stats" style="margin-top:30px">' +
      '<div class="pr-stat pr-ap" style="--c:' + d.c + ';animation-delay:.15s"><b data-count="' + g.n + '">' + n(g.n) + '</b><span>' + pl(g.n, 'событие', 'события', 'событий') + ' за ' + per() + '</span></div>' +
      '<div class="pr-stat pr-ap" style="--c:#ff4d5e;animation-delay:.22s"><b data-count="' + g.crit + '">' + n(g.crit) + '</b><span>' + pl(g.crit, 'критичное', 'критичных', 'критичных') + '</span></div>' +
      '<div class="pr-stat pr-ap" style="animation-delay:.29s"><b data-count="' + g.orgs + '">' + n(g.orgs) + '</b><span>' + pl(g.orgs, 'организация', 'организации', 'организаций') + ' затронуто</span></div></div>';
    add('', top(d.t) + '<div class="pr-in"><div class="pr-row" style="flex:1;gap:70px"><div style="width:620px;flex:0 0 620px">' +
      '<div class="pr-kick" style="--c:' + d.c + '">' + h(d.t) + '</div><h2 class="pr-h" style="--c:' + d.c + ';font-size:54px">' + d.h + '</h2><p class="pr-lead" style="font-size:20px">' + h(d.lead) + (FNG[id] != null ? ref(FNG[id]) : '') + '</p>' + stats + '</div>' +
      '<div class="pr-grow" style="padding-top:20px">' + (g.kinds.length ? '<div class="pr-sub">Что именно происходило</div>' + kindsHTML(g, d.c) : '') + '</div></div></div>',
      { chain: CH[id] || CH.other, fn: FNG[id] != null ? [FNG[id]] : [] });
    if (id === 'security' && P.sec && (P.sec.attackers || P.sec.events)) securityAttacks();
    var cs = cases.filter(function (c) { return c.group === id; });
    if (cs.length) {
      add('', top(d.t + ' — случаи') + '<div class="pr-in"><div class="pr-kick" style="--c:' + d.c + '">Как это было</div><h2 class="pr-h" style="--c:' + d.c + ';font-size:50px">Реальные случаи: <em>' + h(d.short.toLowerCase()) + '</em></h2>' +
        '<div class="pr-cases" style="margin-top:14px">' + cs.slice(0, 4).map(caseHTML).join('') + '</div></div>', { chain: CH[id] || CH.other });
    }
    if (id === 'security') { vulnSlide(); netSlide(); secDone = true; }
  }
  // ---------- контроль уязвимостей (1.0.306) ----------
  function vulnSlide() {
    var v = P.vuln || {};
    if (!v.servers) return;
    var c = '#ff4d5e', good = Math.round(v.good * 100 / v.servers);
    var stats = '<div class="pr-stats" style="grid-template-columns:1fr 1fr">' +
      '<div class="pr-stat pr-ap" style="--c:#2ee8a5"><b data-count="' + v.servers + '">' + n(v.servers) + '</b><span>' + pl(v.servers, 'сервер проверен', 'сервера проверены', 'серверов проверено') + ': роли, обновления, настройки</span></div>' +
      '<div class="pr-stat pr-ap" style="--c:' + (v.avg >= 90 ? '#22c38e' : v.avg >= 60 ? '#ffb020' : '#ff4d5e') + ';animation-delay:.06s"><b>' + n(v.avg) + '<small style="font-size:22px;color:var(--mut)"> / 100</small></b><span>средний балл защищённости</span></div>' +
      '<div class="pr-stat pr-ap" style="--c:#3aa0ff;animation-delay:.12s"><b data-count="' + v.secPending + '">' + n(v.secPending) + '</b><span>' + pl(v.secPending, 'сервер ждёт', 'сервера ждут', 'серверов ждут') + ' обновлений безопасности</span></div>' +
      '<div class="pr-stat pr-ap" style="--c:#c86bff;animation-delay:.18s"><b data-count="' + v.kevHosts + '">' + n(v.kevHosts) + '</b><span>уязвимы к тому, что атакуют сейчас (CISA KEV)' + (FNG.vuln != null ? ref(FNG.vuln) : '') + '</span></div>' +
      '<div class="pr-stat pr-ap" style="--c:#22c38e;animation-delay:.24s;grid-column:span 2"><b data-count="' + good + '" data-suf="%">' + good + '%</b><span>серверов полностью закрыты — остальным мы готовим план устранения</span></div></div>';
    var weak = (v.checks || []).slice(0, 3).map(function (x, i) {
      var ch = splitWhy(x.why);
      return '<div class="pr-weak pr-ap" style="animation-delay:' + (.15 + i * .08) + 's"><div class="hd"><b>' + h(x.title) + '</b><span>' + n(x.n) + ' ' + pl(x.n, 'сервер', 'сервера', 'серверов') + (x.crit ? ' · <em>' + n(x.crit) + ' крит.</em>' : '') + '</span></div>' +
        '<div class="pr-mchain">' + ch.map(function (st, j) { return '<span class="' + (j === ch.length - 1 ? 'end' : '') + '">' + h(st) + '</span>'; }).join('<i>→</i>') + '</div></div>';
    }).join('');
    var roles = (v.roles || []).slice(0, 8).map(function (r) { return '<span class="pr-role">' + h(r.title) + ' <b>' + n(r.n) + '</b></span>'; }).join('');
    add('', top('Контроль уязвимостей') + '<div class="pr-in"><div class="pr-kick" style="--c:' + c + '">Контроль уязвимостей</div><h2 class="pr-h" style="--c:' + c + ';font-size:50px">Одна незакрытая брешь — <em>открытая дверь</em></h2>' +
      '<div class="pr-roles">' + roles + '</div>' +
      '<div class="pr-row" style="margin-top:18px;gap:34px;flex:1;min-height:0"><div style="width:540px;flex:0 0 540px">' + stats + '</div>' +
      '<div class="pr-grow">' + (weak ? '<div class="pr-sub">Самые частые бреши и к чему они ведут</div>' + weak : '<div class="pr-weak"><b>Все серверы закрыты обновлениями и настройками.</b></div>') + '</div></div></div>',
      { chain: ['Одно неустановленное обновление', 'известная уязвимость', 'готовый эксплойт', 'захват сервера без пароля', 'шифрование всей сети'], fn: FNG.vuln != null ? [FNG.vuln] : [] });
  }
  // ---------- контроль локальной сети (1.0.309) ----------
  // Обезличенные числа (presentation_netguard.go) и сценарии «что ловим →
  // к чему ведёт». Слайд показывается и без данных: это возможность продукта.
  function netSlide() {
    var v = P.net || {}, k = v.kinds || {}, c = '#2ee8a5';
    function kn(x) { return k[x] || 0; }
    var stats = '<div class="pr-stats" style="grid-template-columns:1fr 1fr">' + (v.orgs ?
      '<div class="pr-stat pr-ap" style="--c:#2ee8a5"><b data-count="' + v.orgs + '">' + n(v.orgs) + '</b><span>' + pl(v.orgs, 'организация', 'организации', 'организаций') + ' под контролем сети</span></div>' +
      '<div class="pr-stat pr-ap" style="--c:#3aa0ff;animation-delay:.06s"><b data-count="' + v.shares + '">' + n(v.shares) + '</b><span>' + pl(v.shares, 'общая папка', 'общие папки', 'общих папок') + ' под наблюдением' + (v.servers ? ' на ' + n(v.servers) + ' ' + pl(v.servers, 'сервере', 'серверах', 'серверах') : '') + '</span></div>' +
      '<div class="pr-stat pr-ap" style="--c:#ff8a3d;animation-delay:.12s"><b data-count="' + (kn('share-deny') + kn('logon-fail') + kn('lockout')) + '">' + n(kn('share-deny') + kn('logon-fail') + kn('lockout')) + '</b><span>попыток доступа без прав и подбора паролей за ' + h(P.period || 'период') + '</span></div>' +
      '<div class="pr-stat pr-ap" style="--c:#22c38e;animation-delay:.18s"><b data-count="' + (kn('device-new') + kn('device-mac')) + '">' + n(kn('device-new') + kn('device-mac')) + '</b><span>новых и подменённых устройств обнаружено</span></div>' +
      '<div class="pr-stat pr-ap" style="--c:#a07bff;animation-delay:.24s;grid-column:span 2"><b>' + n(v.keep || 90) + '<small style="font-size:22px;color:var(--mut)"> дн.</small></b><span>журнал событий хранится у клиента на главном агенте — отчёт для расследования собирается по запросу за любой период</span></div>'
      : '<div class="pr-stat pr-ap" style="--c:#2ee8a5"><b>90–365</b><span>дней журнал событий хранится у клиента на главном агенте</span></div>' +
      '<div class="pr-stat pr-ap" style="--c:#3aa0ff;animation-delay:.06s"><b>5 мин</b><span>от события до тревоги в Zentrix CSL</span></div>' +
      '<div class="pr-stat pr-ap" style="--c:#ff8a3d;animation-delay:.12s;grid-column:span 2"><b>1 щелчок</b><span>агент сам находит все общие папки сети — администратор выбирает, какие контролировать</span></div>') + '</div>';
    var sc = [
      ['Чужое устройство в сети', kn('device-new') + kn('device-mac'), ['ноутбук гостя или «жучок» в розетке', 'доступ к внутренним ресурсам', 'кража данных изнутри']],
      ['Подбор паролей изнутри', kn('logon-fail') + kn('lockout'), ['заражённый компьютер перебирает пароли', 'вход под учётной записью администратора', 'шифрование всех серверов']],
      ['Попытки открыть чужие папки', kn('share-deny'), ['сотрудник или вирус лезет в бухгалтерию', 'утечка зарплат и договоров', 'ущерб и проверки']],
      ['Заметание следов', kn('log-cleared'), ['очистка журнала безопасности', 'взлом не расследовать', 'повторная атака тем же путём']]
    ];
    var weak = sc.map(function (x, i) {
      return '<div class="pr-weak pr-ap" style="animation-delay:' + (.15 + i * .08) + 's"><div class="hd"><b>' + h(x[0]) + '</b>' + (v.orgs ? '<span>' + n(x[1]) + ' ' + pl(x[1], 'событие', 'события', 'событий') + '</span>' : '') + '</div>' +
        '<div class="pr-mchain">' + x[2].map(function (st, j) { return '<span class="' + (j === x[2].length - 1 ? 'end' : '') + '">' + h(st) + '</span>'; }).join('<i>→</i>') + '</div></div>';
    }).join('');
    add('', top('Контроль локальной сети') + '<div class="pr-in"><div class="pr-kick" style="--c:' + c + '">Контроль локальной сети</div><h2 class="pr-h" style="--c:' + c + ';font-size:50px">Видим, кто стучится <em>в ваши двери изнутри</em></h2>' +
      '<div class="pr-roles"><span class="pr-role">новые устройства</span><span class="pr-role">доступ к общим папкам</span><span class="pr-role">подбор паролей</span><span class="pr-role">подмена адресов</span><span class="pr-role">очистка журналов</span><span class="pr-role">поиск и фильтры для расследования</span></div>' +
      '<div class="pr-row" style="margin-top:18px;gap:34px;flex:1;min-height:0"><div style="width:540px;flex:0 0 540px">' + stats + '</div>' +
      '<div class="pr-grow"><div class="pr-sub">Что ловим и к чему это ведёт</div>' + weak + '</div></div></div>',
      { chain: ['Незамеченное устройство или подбор пароля', 'доступ к общим папкам', 'копирование или шифрование документов', 'простой и утечка'] });
  }
  function securityAttacks() {
    var s = P.sec, c = G.security.c;
    function mini(rows, color) {
      if (!rows || !rows.length) return '<div style="color:var(--mut);font-size:15px">Нет данных</div>';
      var mx = rows[0].n;
      return '<div class="pr-mini">' + rows.map(function (r, i) {
        return '<div class="r pr-ap" style="animation-delay:' + (.2 + i * .05) + 's"><code>' + h(r.title) + '</code><div class="tr"><span style="width:' + Math.max(4, r.n * 100 / mx) + '%;' + (color ? 'background:' + color : '') + '"></span></div><b>' + n(r.n) + '</b></div>';
      }).join('') + '</div>';
    }
    add('', top('Подбор паролей') + '<div class="pr-in"><div class="pr-kick" style="--c:' + c + '">Под прицелом</div><h2 class="pr-h" style="--c:' + c + ';font-size:54px">Ваши серверы <em>уже атакуют</em> — вопрос, видите ли вы это</h2>' +
      '<p class="pr-lead" style="font-size:20px">Боты круглосуточно перебирают пароли к RDP, почте и общим папкам. Zentrix CSL видит каждую волну, поднимает тревогу при входе после подбора и собирает адреса атакующих в готовый список блокировки для роутера MikroTik.' + (FNG.attack != null ? ref(FNG.attack) : '') + '</p>' +
      '<div class="pr-row" style="margin-top:30px;gap:28px;flex:1">' +
      '<div style="width:520px;flex:0 0 520px"><div class="pr-stats" style="grid-template-columns:1fr 1fr">' +
      '<div class="pr-stat pr-ap" style="--c:' + c + '"><b data-count="' + s.attackers + '">' + n(s.attackers) + '</b><span>' + pl(s.attackers, 'атакующий адрес', 'атакующих адреса', 'атакующих адресов') + ' в интернете</span></div>' +
      '<div class="pr-stat pr-ap" style="--c:#ffb020;animation-delay:.08s"><b data-count="' + s.maxPeak + '">' + n(s.maxPeak) + '</b><span>попыток входа в час с одного адреса — рекорд</span></div>' +
      '<div class="pr-stat pr-ap" style="--c:#a07bff;animation-delay:.16s;grid-column:span 2"><b data-count="' + s.events + '">' + n(s.events) + '</b><span>важных событий в журналах безопасности серверов за последние 30 дней</span></div></div></div>' +
      '<div class="pr-grow pr-card"><div class="pr-sub">Какие логины подбирают</div>' + mini(s.logins) + '</div>' +
      // страны известны только для адресов, уже определённых геобазой панели
      ((s.countries || []).length ? '<div class="pr-grow pr-card"><div class="pr-sub">Откуда атакуют</div>' + mini(s.countries, 'linear-gradient(90deg,#7b5cff,#3aa0ff)') + '</div>' : '') +
      '</div></div>', { chain: ['Пароль «Admin123»', 'подобран ботом за ночь', 'вход по RDP', 'отключена защита', 'зашифрованы серверы и бэкапы'], fn: FNG.attack != null ? [FNG.attack] : [] });
  }
  var secDone = false;
  ['security', 'hardware', 'software', 'backup', 'avail'].forEach(groupSlides);
  // без событий безопасности за период слайды уязвимостей и контроля сети
  // всё равно нужны (1.0.309)
  if (!secDone) { vulnSlide(); netSlide(); }

  // ---------- инвентаризация и модернизация (1.0.306) ----------
  var UR = { crit: ['немедленно', '#ff4d5e'], high: ['срочно, 1–2 недели', '#ffb020'], plan: ['плановая замена', '#3aa0ff'] };
  function firstSent(t, max) {
    var parts = String(t || '').match(/[^.!?]+[.!?]+/g) || [String(t || '')], out = '';
    for (var i = 0; i < parts.length && (out + parts[i]).length <= (max || 260); i++) out += parts[i];
    if (out) return out.trim();
    var cut = String(t || '').slice(0, max || 260);
    return cut.length < String(t || '').length ? cut.replace(/\s+\S*$/, '') + '…' : cut.trim();
  }
  (function () {
    var v = P.inv || {};
    if (!v.computers && !(v.equip || []).length) return;
    var kmx = (v.kinds || []).reduce(function (m, k) { return Math.max(m, k.n); }, 1);
    var kinds = (v.kinds || []).map(function (k, i) {
      return '<div class="r pr-ap" style="animation-delay:' + (.2 + i * .05) + 's"><code style="font-family:var(--font)">' + h(k.title) + '</code><div class="tr"><span style="width:' + Math.max(4, k.n * 100 / kmx) + '%;background:linear-gradient(90deg,#3aa0ff,#7b5cff)"></span></div><b>' + n(k.n) + '</b></div>';
    }).join('');
    var eq = (v.equip || []).slice(0, 4).map(function (e, i) {
      var u = UR[e.urgency] || UR.plan;
      return '<div class="pr-eq pr-ap" style="--c:' + u[1] + ';animation-delay:' + (.15 + i * .07) + 's"><div class="o">' + h(e.org) + ' · ' + h(e.role) + '<span>' + h(u[0]) + '</span></div><b>' + h(e.item) + (e.qty > 1 ? ' × ' + e.qty : '') + '</b>' + (e.spec ? ' <small>' + h(e.spec) + '</small>' : '') +
        '<div class="w">' + h(firstSent(e.why, 170)) + '</div></div>';
    }).join('');
    add('', top('Инвентаризация') + '<div class="pr-in"><div class="pr-kick" style="--c:#3aa0ff">Инвентаризация и модернизация</div><h2 class="pr-h" style="--c:#3aa0ff;font-size:50px">Знаем каждый сервер — <em>и что заменить заранее</em></h2>' +
      '<div class="pr-row" style="margin-top:14px;gap:34px;flex:1;min-height:0"><div style="width:560px;flex:0 0 560px"><div class="pr-stats" style="grid-template-columns:1fr 1fr">' +
      '<div class="pr-stat pr-ap" style="--c:#2ee8a5"><b data-count="' + (v.computers || 0) + '">' + n(v.computers) + '</b><span>' + pl(v.computers || 0, 'компьютер', 'компьютера', 'компьютеров') + ' в инвентаризации: ' + n(v.servers) + ' ' + pl(v.servers || 0, 'сервер', 'сервера', 'серверов') + ', ' + n(v.pcs) + ' ПК</span></div>' +
      '<div class="pr-stat pr-ap" style="--c:#ff4d5e;animation-delay:.06s"><b data-count="' + (v.osExpired || 0) + '">' + n(v.osExpired) + '</b><span>с Windows без поддержки — ' + n(v.osSoon) + ' на подходе</span></div>' +
      '<div class="pr-stat pr-ap" style="--c:#ff4d5e;animation-delay:.12s"><b data-count="' + (v.eqCrit || 0) + '">' + n(v.eqCrit) + '</b><span>' + pl(v.eqCrit || 0, 'единица', 'единицы', 'единиц') + ' оборудования — заменить немедленно</span></div>' +
      '<div class="pr-stat pr-ap" style="--c:#3aa0ff;animation-delay:.18s"><b data-count="' + ((v.eqHigh || 0) + (v.eqPlan || 0)) + '">' + n((v.eqHigh || 0) + (v.eqPlan || 0)) + '</b><span>— в план закупок, без простоя</span></div></div>' +
      (kinds ? '<div class="pr-sub" style="margin-top:18px">План модернизации: что устарело</div><div class="pr-mini">' + kinds + '</div>' : '') + '</div>' +
      '<div class="pr-grow">' + (eq ? '<div class="pr-sub">Что заменить — с обоснованием для руководителя</div>' + eq : '<div class="pr-weak">Оборудование в порядке — замен не требуется.</div>') + '</div></div></div>',
      { chain: ['Старый диск, батарея или Windows без поддержки', 'внезапный отказ', 'аварийная закупка втридорога', 'дни простоя'] });

    // письма на закупку — по регламенту и при выходе из строя
    var org0 = ((P.orgRows || [])[0] || {}).name || 'ООО «Пример»';
    var plan = v.plan || { org: org0, role: 'сервер 1С', item: 'Батарея кэша RAID-контроллера', spec: 'как у установленной', qty: 1, why: 'Батарея — расходный элемент со сроком службы 3–5 лет. Без исправной батареи контроллер отключает кэш записи: 1С и SQL работают в разы медленнее, а при пропадании питания данные из кэша могут потеряться.', ex: 1 };
    var fail = v.fail || { org: org0, role: 'контроллер домена', item: 'Жёсткий диск SAS', spec: 'того же объёма и интерфейса, что в массиве', qty: 1, why: 'Диск отказал. RAID-массив работает без избыточности: отказ ещё одного диска — потеря данных и остановка сервера со всеми службами.', ex: 1 };
    var today = P.generated || '';
    function dplus(days) { var p = today.split('.'); var d = p.length === 3 ? new Date(+p[2], +p[1] - 1, +p[0]) : new Date(); d.setDate(d.getDate() + days); return ('0' + d.getDate()).slice(-2) + '.' + ('0' + (d.getMonth() + 1)).slice(-2) + '.' + d.getFullYear(); }
    function letter(e, kind) {
      var urgent = kind === 'fail';
      var subj = urgent ? 'Об отказе оборудования и срочной закупке' : 'О плановой замене оборудования по регламенту';
      var p1 = urgent
        ? today + ' система мониторинга Zentrix CSL зафиксировала отказ оборудования на сервере «' + e.role + '». Сервер продолжает работу, но без запаса прочности.'
        : 'В соответствии с регламентом технического обслуживания и по данным круглосуточного мониторинга Zentrix CSL на сервере «' + e.role + '» требуется плановая замена.';
      var chain = urgent ? 'следующий отказ — остановка сервера — потеря данных и простой всех сотрудников' : 'отказ в рабочее время — аварийная закупка по завышенной цене — простой на время поставки';
      return '<div class="pr-letter pr-ap' + (urgent ? ' urgent' : '') + '" style="animation-delay:' + (urgent ? '.25' : '.1') + 's"><div class="lh"><b>' + h(prTitle) + '</b><span>' + h(contacts(pr).join(' · ')) + '</span></div>' +
        '<div class="mt"><div>Исх. № ____ от ' + h(today) + (urgent ? '<br><b class="urg">СРОЧНО</b>' : '') + '</div><div class="to">Руководителю<br>' + h(e.org) + '</div></div>' +
        '<div class="sj">' + h(subj) + '</div><p>' + h(p1) + '</p>' +
        '<table><tr><th>Наименование</th><th>Характеристики</th><th>Кол-во</th></tr><tr><td>' + h(e.item) + '</td><td>' + h(e.spec || 'по данным мониторинга') + '</td><td>' + (e.qty || 1) + '</td></tr></table>' +
        '<p><b>Обоснование.</b> ' + h(firstSent(e.why, 220)) + '</p><p class="cq"><b>Если отложить:</b> ' + h(chain) + '.</p>' +
        '<p>' + (urgent ? 'Просим согласовать закупку в течение 1–2 рабочих дней. До замены: резервные копии проверены, нагрузка на сервер под наблюдением.' : 'Просим согласовать закупку до ' + h(dplus(30)) + '. Замена выполняется в окно обслуживания, без остановки работы.') + '</p>' +
        '<div class="sg"><span>Ответственный инженер</span><span>__________ / подпись</span></div><div class="ex">образец</div></div>';
    }
    add('', top('Письма на закупку') + '<div class="pr-in"><div class="pr-kick" style="--c:#3aa0ff">Готовые документы</div><h2 class="pr-h" style="--c:#3aa0ff;font-size:44px;margin-bottom:14px">Письмо на закупку — <em>по регламенту и при отказе</em></h2>' +
      '<div class="pr-letters">' + letter(plan, 'plan') + letter(fail, 'fail') + '</div></div>',
      { chain: ['Плановая замена: день и без простоя', 'отложили', 'отказ в рабочее время', 'недели простоя и срочная закупка'] });
  })();

  // ---------- организации ----------
  (function () {
    var rows = P.orgRows || [];
    if (!rows.length) return;
    var mx = Math.max.apply(null, rows.map(function (o) { return o.n; }).concat([1]));
    var list = rows.map(function (o, i) {
      var segs = GID.map(function (g) { return o.by[g] ? '<span style="width:' + (o.by[g] * 100 / mx) + '%;background:' + G[g].c + '"></span>' : ''; }).join('');
      var ini = o.name.replace(/^[^«]*«/, '').replace(/»$/, '').split(/\s+/).map(function (w) { return w.charAt(0); }).join('').slice(0, 2).toUpperCase();
      return '<div class="pr-org pr-ap" style="animation-delay:' + (i * .04) + 's"><div class="i">' + h(ini) + '</div><div class="n">' + h(o.name) + '<small>' + h(o.sector) + (o.servers ? ' · ' + n(o.servers) + ' ' + pl(o.servers, 'сервер', 'сервера', 'серверов') : '') + (o.pcs ? ' · ' + n(o.pcs) + ' ПК' : '') + '</small></div>' +
        '<div class="tr">' + segs + '</div><div class="v">' + n(o.n) + '</div></div>';
    }).join('');
    add('', top('Организации') + '<div class="pr-in"><div class="pr-kick">Наши клиенты</div><h2 class="pr-h" style="font-size:52px">Каждая организация — <em>под присмотром</em></h2>' +
      '<p class="pr-lead" style="font-size:19px">События за ' + per() + ' по организациям. Названия вымышлены и меняются при каждом открытии презентации — настоящие клиенты не раскрываются.</p>' +
      '<div class="pr-orgs">' + list + '</div><div class="pr-legend" style="margin-top:14px;font-size:14px">' + groups.map(function (g) { return '<span><i style="background:' + G[g.id].c + '"></i>' + h(G[g.id].short) + '</span>'; }).join('') + '</div></div>',
      { chain: ['У каждой организации свои «мелочи»', 'без присмотра копятся годами', 'одна становится аварией', 'неделя простоя'] });
  })();

  // ---------- реакция ----------
  (function () {
    var r = P.react || {};
    if (!r.total) return;
    var acked = r.total ? Math.round(r.acked * 100 / r.total) : 0;
    var C = 2 * Math.PI * 96, off = C * (1 - acked / 100);
    var bk = r.buckets || [], mx = Math.max.apply(null, bk.map(function (b) { return b.n; }).concat([1]));
    var cols = ['#2ee8a5', '#9bdc5a', '#ffd23f', '#ffb020', '#ff7a1a'];
    var bars = '<div class="pr-kinds">' + bk.map(function (b, i) {
      return '<div class="pr-k pr-ap" style="--c:' + cols[i % cols.length] + ';animation-delay:' + (.15 + i * .07) + 's"><div class="t">' + h(b.title) + '</div><div class="v">' + n(b.n) + '</div><div class="tr"><span style="width:' + Math.max(2, b.n * 100 / mx) + '%"></span></div></div>';
    }).join('') + '</div>';
    add('', top('Скорость реакции') + '<div class="pr-in"><div class="pr-kick">Реакция</div><h2 class="pr-h">Минуты, <em>а не часы</em></h2>' +
      '<p class="pr-lead" style="font-size:20px">Тревога приходит дежурному в Telegram и в мобильное приложение. Время ниже — от начала события до подтверждения инженером, по журналу Zentrix CSL.</p>' +
      '<div class="pr-rx"><div class="big"><div class="pr-row" style="align-items:center;gap:30px"><div class="pr-ring"><svg viewBox="0 0 220 220"><defs><linearGradient id="prg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#2ee8a5"/><stop offset="1" stop-color="#7b5cff"/></linearGradient></defs>' +
      '<circle class="bgc" cx="110" cy="110" r="96" fill="none" stroke-width="16"/><circle class="fg" cx="110" cy="110" r="96" fill="none" stroke-width="16" stroke-dasharray="' + C.toFixed(1) + '" stroke-dashoffset="' + off.toFixed(1) + '" data-off="' + off.toFixed(1) + '" data-c="' + C.toFixed(1) + '"/></svg>' +
      '<div><b data-count="' + acked + '" data-suf="%">' + acked + '%</b><span>подтверждено</span></div></div>' +
      '<div class="pr-stats" style="grid-template-columns:1fr;flex:1"><div class="pr-stat pr-ap" style="--c:#2ee8a5"><b>' + mins(r.medianAck) + '</b><span>медиана времени реакции</span></div>' +
      '<div class="pr-stat pr-ap" style="--c:#8fd8ff;animation-delay:.08s"><b>' + mins(r.medianFix) + '</b><span>медиана до устранения</span></div></div></div>' +
      '<div class="pr-stat pr-ap" style="--c:#c86bff;animation-delay:.16s"><b data-count="' + r.night + '">' + n(r.night) + '</b><span>' + pl(r.night, 'событие пришлось', 'события пришлись', 'событий пришлись') + ' на ночь и выходные — мониторинг не спит</span></div></div>' +
      '<div><div class="pr-sub">Распределение времени реакции</div>' + bars + '</div></div></div>',
      { chain: ['Тревога в первую минуту', 'инженер подтвердил', 'устранено до последствий', 'пользователи не заметили'], pos: true });
  })();

  // ---------- возможности ----------
  (function () {
    var caps = [
      ['agent', '#2ee8a5', 'Агенты Windows и Linux', 'Процессор, память, диски, S.M.A.R.T., службы, журналы, 1С и SQL — с каждого сервера и рабочей станции.'],
      ['hardware', '#ffb020', 'Серверное оборудование', 'RAID, диски за контроллером, датчики, блоки питания — через VMware ESXi, iDRAC, iLO и SSH.'],
      ['security', '#ff4d5e', 'Безопасность', 'Подбор паролей, новые администраторы, шифровальщики, файлы-приманки, чёрный список для MikroTik.'],
      ['backup', '#a07bff', 'Резервные копии', 'Ежедневная проверка заданий Vinchin и резервных копий SQL, теневые копии Windows.'],
      ['layers', '#3aa0ff', 'Виртуализация', 'VMware ESXi и vCenter, Hyper-V: хосты, виртуальные машины, снимки, хранилища.'],
      ['globe', '#22c3e6', 'Сеть и связь', 'Сайты и порты, роутеры, SNMP-оборудование, ИБП, качество интернет-каналов.'],
      ['bell', '#ff7a1a', 'Мгновенные уведомления', 'Telegram, мобильное приложение, график дежурств и эскалация, если тревогу не взяли в работу.'],
      ['doc', '#9bc53d', 'Отчёты и документы', 'Ежемесячные отчёты, инвентаризация, рейтинг стабильности, акты выполненных работ.']
    ];
    add('', top('Возможности') + '<div class="pr-in"><div class="pr-kick">Zentrix CSL</div><h2 class="pr-h">Всё, что важно, — <em>в одной панели</em></h2>' +
      '<p class="pr-lead" style="font-size:20px">Собственная разработка: программный комплекс, созданный инженерами, которые сами отвечают за инфраструктуру клиентов.</p>' +
      '<div class="pr-caps">' + caps.map(function (c, i) {
        return '<div class="pr-cap pr-ap" style="animation-delay:' + (i * .06) + 's">' + ic(c[0], c[1]) + '<h3>' + h(c[2]) + '</h3><p>' + h(c[3]) + '</p></div>';
      }).join('') + '</div></div>', { chain: ['Видим мелочь сразу', 'предупреждаем дежурного', 'устраняем до аварии', 'отчитываемся фактами'], pos: true });
  })();

  // ---------- соответствие ОАЦ РБ и подготовка к аттестации ----------
  (function () {
    var norms = [
      { t: 'Закон Республики Беларусь № 99-З «О защите персональных данных»', u: 'https://www.base.spinform.ru/show_doc.fwx?rgn=132096' },
      { t: 'Приказ ОАЦ № 195', u: 'https://prg.kz/document/?doc_id=33081222' },
      { t: 'Приказ ОАЦ № 66 с изменениями', u: 'https://www.base.spinform.ru/show_doc.fwx?rgn=136350' },
      { t: 'ОАЦ', u: 'https://oac.gov.by/' },
      { t: 'Национальный центр защиты персональных данных', u: 'https://cpd.by/' }
    ];
    add('', top('Соответствие ОАЦ РБ') + '<div class="pr-in"><div class="pr-kick" style="--c:#2ee8a5">Новый контур контроля</div>' +
      '<h2 class="pr-h">От разовой проверки — к <em>постоянному контролю</em></h2>' +
      '<p class="pr-lead">Zentrix CSL помогает оценивать техническую готовность инфраструктуры к выполнению применимых требований по защите информации и персональных данных в Республике Беларусь.</p>' +
      '<div class="pr-row" style="gap:22px;flex:1;min-height:0;margin-top:18px">' +
        '<div class="pr-grow pr-card"><div class="pr-sub">Что контролируем</div>' +
          '<div class="pr-news"><div class="no">01</div><div><div class="t">Учётные записи и разграничение доступа</div><div class="src">Аутентификация, привилегии, удалённый доступ</div></div></div>' +
          '<div class="pr-news"><div class="no">02</div><div><div class="t">Журналирование и защита событий</div><div class="src">Полнота сбора, доставка, хранение и целостность</div></div></div>' +
          '<div class="pr-news"><div class="no">03</div><div><div class="t">Защита инфраструктуры и данных</div><div class="src">Сеть, конечные узлы, обновления, резервные копии</div></div></div>' +
          '<div class="pr-news"><div class="no">04</div><div><div class="t">Уязвимости и инциденты</div><div class="src">Выявление рисков, приоритеты и контроль устранения</div></div></div>' +
        '</div>' +
        '<div class="pr-grow pr-card"><div class="pr-sub">Как работает аудит клиента</div>' +
          '<div class="pr-stats" style="grid-template-columns:1fr 1fr">' +
            '<div class="pr-stat" style="--c:#3aa0ff"><b>01</b><span>Отдельный отчёт по каждому клиенту</span></div>' +
            '<div class="pr-stat" style="--c:#a07bff"><b>02</b><span>Доказательства из конфигурации и телеметрии агентов</span></div>' +
            '<div class="pr-stat" style="--c:#ffb020"><b>03</b><span>Статусы, риски и нормативные ссылки</span></div>' +
            '<div class="pr-stat" style="--c:#2ee8a5"><b>04</b><span>Рекомендации и повторная проверка</span></div>' +
          '</div>' +
          '<p class="pr-src" style="margin-top:16px">Отсутствие технического доказательства отмечается как «Не подтверждено», а не как автоматически установленное нарушение.</p>' +
        '</div>' +
      '</div>' +
      '<div class="pr-src" style="margin-top:12px">Нормативная сверка: ' + norms.map(function (x) { return '<a href="' + h(x.u) + '" target="_blank" rel="noopener noreferrer">' + h(x.t) + '</a>'; }).join(' · ') + '</div>' +
      '</div>', { chain: ['Нет видимости состояния мер защиты', 'несоответствие остаётся незамеченным', 'риск выявляется при проверке', 'регулярный аудит показывает пробелы заранее'] });
  })();

  (function () {
    add('', top('Подготовка к аттестации') + '<div class="pr-in"><div class="pr-kick" style="--c:#a07bff">Сопровождение готовности</div>' +
      '<h2 class="pr-h">Подготовиться к аттестации — <em>поэтапно и с доказательствами</em></h2>' +
      '<p class="pr-lead">Dashboard формирует техническую картину и помогает организовать устранение замечаний. Подготовка строится совместно с ответственными специалистами организации и профильными исполнителями.</p>' +
      '<div class="pr-groups" style="grid-template-columns:repeat(3,1fr)">' +
        '<div class="pr-g" style="--c:#3aa0ff">' + ic('layers','#3aa0ff') + '<h3>1. Обследование</h3><p>Границы информационной системы, активы, узлы, потоки данных, роли и категории информации.</p></div>' +
        '<div class="pr-g" style="--c:#a07bff">' + ic('doc','#a07bff') + '<h3>2. Документы и доказательства</h3><p>Инвентаризация документов, политик, регламентов, схем, журналов и результатов испытаний.</p></div>' +
        '<div class="pr-g" style="--c:#ffb020">' + ic('chart','#ffb020') + '<h3>3. План устранения</h3><p>Реестр несоответствий, приоритеты P0/P1/P2, ответственные, сроки и контроль закрытия.</p></div>' +
        '<div class="pr-g" style="--c:#2ee8a5">' + ic('agent','#2ee8a5') + '<h3>4. Техническая настройка</h3><p>Доступы, журналы, обновления, сегментация, резервирование и защита конечных узлов.</p></div>' +
        '<div class="pr-g" style="--c:#ff4d5e">' + ic('bell','#ff4d5e') + '<h3>5. Проверка готовности</h3><p>Повторный аудит, сбор подтверждений, контроль остаточных рисков и подготовка к обследованию.</p></div>' +
        '<div class="pr-g" style="--c:#7b8ea3">' + ic('lock','#7b8ea3') + '<h3>6. Поддержание результата</h3><p>Непрерывный мониторинг изменений и своевременное выявление новых отклонений.</p></div>' +
      '</div>' +
      '<div class="pr-card" style="margin-top:18px"><div class="pr-sub">Границы ответственности</div><p style="font-size:17px;line-height:1.55">Система автоматизирует технический мониторинг, аудит и управление устранением замечаний. Она не заменяет обследование в установленном порядке, разработку и утверждение обязательных организационных документов, независимую оценку и официальную аттестацию уполномоченными субъектами. Применимые требования, класс системы и состав документов определяются по результатам обследования.</p></div>' +
      '</div>', { chain: ['Неучтённый актив или документ', 'пробел в системе защиты', 'замечание при обследовании', 'планомерная подготовка снижает риск задержки'] });
  })();

  // ---------- финал: контакты ----------
  add('pr-final', '<div class="pr-in"><div class="pr-brand pr-ap"><img src="' + h(LOGO) + '" alt=""><span>Zentrix <b>CSL</b><small>мониторинг и защита 24/7</small></span></div>' +
    '<h2 class="pr-h pr-ap" style="animation-delay:.1s;margin-top:34px">Давайте посмотрим на <em>вашу</em> инфраструктуру</h2>' +
    '<p class="pr-lead pr-ap" style="animation-delay:.2s">Подключим мониторинг, покажем первые находки и расскажем, что стоит исправить в первую очередь.</p>' +
    '<div class="pr-contact"><div class="pr-card glow pr-co pr-ap" style="animation-delay:.3s"><div class="lbl">Свяжитесь с нами</div><div class="t">' + h(prTitle) + '</div><div class="r">' +
    (pr.phone ? '<span>' + svgI('phone') + h(pr.phone) + '</span>' : '') + (pr.email ? '<span>' + svgI('mail') + h(pr.email) + '</span>' : '') +
    (pr.site ? '<span>' + svgI('globe') + h(pr.site) + '</span>' : '') + '</div>' + (pr.address ? '<div class="r" style="font-size:18px">' + '<span>' + svgI('pin') + h(pr.address) + '</span></div>' : '') + '</div>' +
    '<div class="pr-card pr-dev pr-ap" style="animation-delay:.42s"><div class="lbl">Разработчик Zentrix CSL</div><b>' + h(dv.Name) + '</b><div>' + h(dv.Group) + '</div><div>' + h(dv.Address) + '</div><div>тел. ' + h(dv.Phone) + ' · ' + h(dv.Email) + ' · ' + h(dv.Site) + '</div></div></div></div>',
    { chain: ['Каждая авария начинается с мелочи', 'мы видим её первыми', 'обрываем цепочку на первом звене', 'ваш бизнес работает'], pos: true });

  // ---------- сборка ----------
  var total = slides.length;
  var stage = document.createElement('div');
  stage.className = 'pr-stage';
  stage.innerHTML = slides.map(function (s, i) {
    var fns = s.fn.filter(function (k) { return k < FN.length; });
    var band = s.chain || fns.length || s.note ? '<div class="pr-band">' + (s.chain ? chainHTML(s.chain, s.pos) : '<span class="grow"></span>') +
      (fns.length || s.note ? '<div class="pr-fn">' + fns.map(fnLine).join('') + (s.note ? '<div class="pr-fnl">' + s.note + '</div>' : '') + '</div>' : '') + '</div>' : '';
    return '<section class="pr-slide ' + s.cls + (band ? ' has-band' : '') + (fns.length || s.note ? ' has-fn' : '') + '" data-i="' + i + '">' + s.inner + band +
      '<div class="pr-foot"><div class="l">' + footL + '<br>' + h(P.foot || '') + ' Сформировано ' + h(P.generated) + '.</div><div class="n">' + (i + 1) + ' / ' + total + '</div></div></section>';
  }).join('');
  deck.appendChild(stage);
  deck.insertAdjacentHTML('beforeend',
    '<button type="button" class="pr-nav l" id="pr-prev" aria-label="Назад">‹</button><button type="button" class="pr-nav r" id="pr-next" aria-label="Вперёд">›</button>' +
    '<div class="pr-prog" id="pr-prog"></div>' +
    '<div class="pr-ctl" id="pr-ctl" title="← → — листать · F — полный экран · P — PDF">' +
      '<div class="pr-dots" id="pr-dots">' + slides.map(function (_, i) { return '<button type="button" data-go="' + i + '" aria-label="Слайд ' + (i + 1) + '"></button>'; }).join('') + '</div>' +
      '<span class="pr-sep"></span>' +
      '<button type="button" class="pr-ic" id="pr-fs" title="Полный экран (F)" aria-label="Полный экран"><svg viewBox="0 0 24 24"><path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5"/></svg></button>' +
      '<button type="button" class="pr-ic" id="pr-print" title="Печать или PDF — по слайду на страницу (P)" aria-label="PDF"><svg viewBox="0 0 24 24"><path d="M7 9V3h10v6M7 17H4v-7h16v7h-3M7 14h10v7H7z"/></svg><span>PDF</span></button>' +
      // «⬇ HTML» (1.0.307): та же интерактивная презентация одним файлом для
      // клиента — с теми же вымышленными названиями (зерно P.seed)
      (P.file || !P.seed ? '' : '<a class="pr-ic" id="pr-save" href="/api/presentation?days=' + encodeURIComponent(P.days || 90) + '&seed=' + encodeURIComponent(P.seed) + '&download=1" download title="Сохранить интерактивную презентацию одним HTML-файлом — для отправки клиенту" aria-label="Сохранить HTML"><svg viewBox="0 0 24 24"><path d="M12 3v12M7 10l5 5 5-5M5 20h14"/></svg><span>HTML</span></a>') +
    '</div>');
  var nojs = document.getElementById('pr-nojs');
  if (nojs) nojs.parentNode.removeChild(nojs);

  var els = stage.querySelectorAll('.pr-slide'), cur = -1;
  function fit() {
    var s = Math.min(window.innerWidth / 1600, window.innerHeight / 900);
    document.documentElement.style.setProperty('--s', s.toFixed(4));
  }
  function countUp(root) {
    var list = root.querySelectorAll('[data-count]');
    Array.prototype.forEach.call(list, function (e) {
      var to = +e.getAttribute('data-count') || 0, suf = e.getAttribute('data-suf') || '', t0 = null, dur = 1300;
      if (!to) return;
      function step(ts) {
        if (!t0) t0 = ts;
        var k = Math.min(1, (ts - t0) / dur), v = Math.round(to * (1 - Math.pow(1 - k, 3)));
        e.textContent = n(v) + suf;
        if (k < 1) requestAnimationFrame(step);
      }
      requestAnimationFrame(step);
    });
    Array.prototype.forEach.call(root.querySelectorAll('.pr-ring .fg'), function (c) {
      c.style.transition = 'none'; c.setAttribute('stroke-dashoffset', c.getAttribute('data-c'));
      void c.getBoundingClientRect();
      c.style.transition = ''; setTimeout(function () { c.setAttribute('stroke-dashoffset', c.getAttribute('data-off')); }, 60);
    });
  }
  function go(i) {
    i = Math.max(0, Math.min(total - 1, i));
    if (i === cur) return;
    Array.prototype.forEach.call(els, function (s, j) {
      s.classList.toggle('on', j === i);
      s.classList.toggle('prev', j < i);
      s.classList.remove('pr-on');
    });
    var s = els[i];
    void s.offsetWidth; // перезапуск анимаций появления
    s.classList.add('pr-on');
    countUp(s);
    cur = i;
    document.getElementById('pr-prog').style.width = ((i + 1) * 100 / total) + '%';
    Array.prototype.forEach.call(document.querySelectorAll('#pr-dots button'), function (b, j) { b.classList.toggle('on', j === i); });
    try { history.replaceState(null, '', '#' + (i + 1)); } catch (e) { /* */ }
  }
  function fs() {
    if (document.fullscreenElement) document.exitFullscreen();
    else if (document.documentElement.requestFullscreen) document.documentElement.requestFullscreen();
  }
  function printAll() {
    Array.prototype.forEach.call(els, function (s) { s.classList.add('pr-on'); });
    window.print();
  }
  window.addEventListener('resize', fit);
  document.addEventListener('keydown', function (e) {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    if ((e.key === 'Enter' || e.key === ' ') && e.target && e.target.tagName === 'BUTTON') return;
    var k = e.key;
    if (k === 'ArrowRight' || k === 'PageDown' || k === ' ' || k === 'Enter') { e.preventDefault(); go(cur + 1); }
    else if (k === 'ArrowLeft' || k === 'PageUp' || k === 'Backspace') { e.preventDefault(); go(cur - 1); }
    else if (k === 'Home') go(0);
    else if (k === 'End') go(total - 1);
    else if (k === 'f' || k === 'F' || k === 'а' || k === 'А') fs();
    else if (k === 'p' || k === 'P' || k === 'з' || k === 'З') printAll();
  });
  document.addEventListener('click', function (e) {
    var t = e.target.closest ? e.target.closest('#pr-prev,#pr-next,#pr-fs,#pr-print,[data-go]') : null;
    if (!t) return;
    if (t.id === 'pr-prev') go(cur - 1);
    else if (t.id === 'pr-next') go(cur + 1);
    else if (t.id === 'pr-fs') fs();
    else if (t.id === 'pr-print') printAll();
    else go(+t.getAttribute('data-go'));
  });
  var tx = null;
  document.addEventListener('touchstart', function (e) { tx = e.touches[0].clientX; }, { passive: true });
  document.addEventListener('touchend', function (e) {
    if (tx == null) return;
    var dx = e.changedTouches[0].clientX - tx; tx = null;
    if (Math.abs(dx) > 50) go(cur + (dx < 0 ? 1 : -1));
  });
  // панель управления появляется при движении мыши и прячется через 2,5 с,
  // чтобы не закрывать слайд во время показа
  var idle = null;
  function wake() {
    deck.classList.add('pr-awake');
    clearTimeout(idle);
    idle = setTimeout(function () {
      var bar = document.getElementById('pr-ctl');
      if (bar && bar.matches(':hover')) { wake(); return; }
      deck.classList.remove('pr-awake');
    }, 2500);
  }
  document.addEventListener('mousemove', wake, { passive: true });
  document.addEventListener('touchstart', wake, { passive: true });
  fit();
  wake();
  var start = parseInt((location.hash || '').slice(1), 10);
  go(start > 0 ? start - 1 : 0);
})();
