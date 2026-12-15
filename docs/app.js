(function (root) {
  'use strict';

  // =========================================================================
  // 1. PURE PARSERS (UTF-8 / Windows-1251 CSV/TSV, XML, XLSX via native APIs)
  // =========================================================================

  function decodeTextBuffer(uint8) {
    if (typeof uint8 === 'string') return uint8;
    const bytes = uint8 instanceof Uint8Array ? uint8 : new Uint8Array(uint8);
    // Strip UTF-8 BOM if present
    if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
      return new TextDecoder('utf-8').decode(bytes.subarray(3));
    }
    try {
      return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } catch (_) {
      try {
        return new TextDecoder('windows-1251').decode(bytes);
      } catch (__) {
        return new TextDecoder('utf-8').decode(bytes);
      }
    }
  }

  function detectDelimiter(text) {
    const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0).slice(0, 10);
    const candidates = [';', '\t', ','];
    let best = ';';
    let bestScore = -1;
    for (const sep of candidates) {
      let score = 0;
      for (const line of lines) {
        const parts = splitCsvLine(line, sep);
        if (parts.length > 1) score += parts.length;
      }
      if (score > bestScore) {
        bestScore = score;
        best = sep;
      }
    }
    return best;
  }

  function splitCsvLine(line, sep) {
    const out = [];
    let cur = '';
    let inQuotes = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (inQuotes) {
        if (ch === '"') {
          if (line[i + 1] === '"') {
            cur += '"';
            i++;
          } else {
            inQuotes = false;
          }
        } else {
          cur += ch;
        }
      } else {
        if (ch === '"') {
          inQuotes = true;
        } else if (ch === sep) {
          out.push(cur.trim());
          cur = '';
        } else {
          cur += ch;
        }
      }
    }
    out.push(cur.trim());
    return out;
  }

  function parseCsvRows(text) {
    const clean = text.replace(/^\uFEFF/, '');
    const sep = detectDelimiter(clean);
    const rawLines = clean.split(/\r?\n/);
    const rows = [];
    for (const line of rawLines) {
      if (!line.trim()) continue;
      rows.push(splitCsvLine(line, sep));
    }
    return { sep, rows };
  }

  function rowsToObjects(rows, headerMatchers) {
    if (!rows.length) return { headers: [], records: [] };
    let headerIdx = 0;
    if (headerMatchers && headerMatchers.length) {
      for (let i = 0; i < Math.min(rows.length, 15); i++) {
        if (rows[i].length < 2) continue;
        const joined = rows[i].join(' ').toLowerCase();
        if (headerMatchers.some((m) => joined.includes(m))) {
          headerIdx = i;
          break;
        }
      }
    }
    const headers = rows[headerIdx].map((h) => String(h || '').trim());
    const records = [];
    for (let i = headerIdx + 1; i < rows.length; i++) {
      const r = rows[i];
      if (!r || r.every((c) => !String(c || '').trim())) continue;
      const obj = { __row: i + 1 };
      for (let c = 0; c < headers.length; c++) {
        obj[headers[c]] = r[c] !== undefined ? String(r[c]).trim() : '';
      }
      records.push(obj);
    }
    return { headers, records };
  }

  function parseNum(val) {
    if (typeof val === 'number') return Number.isFinite(val) ? val : 0;
    if (val === null || val === undefined) return 0;
    let s = String(val)
      .replace(/[\u00A0\u202F\s]/g, '')
      .replace(/[₽рРрубRUB]/g, '')
      .replace(/,/g, '.');
    if (!s || s === '-') return 0;
    const n = Number(s);
    return Number.isFinite(n) ? n : 0;
  }

  function round2(n) {
    return Math.round((Number(n) + Number.EPSILON) * 100) / 100;
  }

  function fmtMoney(n) {
    const v = round2(n);
    const sign = v < 0 ? '-' : '';
    const abs = Math.abs(v).toFixed(2);
    const [intPart, decPart] = abs.split('.');
    const grouped = intPart.replace(/\B(?=(\d{3})+(?!\d))/g, ' ');
    return `${sign}${grouped}.${decPart}`;
  }

  function fmtPct(n) {
    return `${round2(n).toFixed(2)}%`;
  }

  function getField(obj, aliases) {
    const keys = Object.keys(obj);
    for (const alias of aliases) {
      const target = alias.toLowerCase();
      for (const k of keys) {
        if (k.toLowerCase() === target) return obj[k];
      }
    }
    for (const alias of aliases) {
      const target = alias.toLowerCase();
      for (const k of keys) {
        if (k.toLowerCase().includes(target)) return obj[k];
      }
    }
    return '';
  }

  // Minimal zero-CDN XLSX parser using native DecompressionStream('deflate-raw')
  async function inflateRaw(compressed) {
    if (typeof DecompressionStream === 'undefined') {
      throw new Error('Браузер не поддерживает DecompressionStream. Сохраните файл как CSV.');
    }
    const ds = new DecompressionStream('deflate-raw');
    const writer = ds.writable.getWriter();
    writer.write(compressed);
    writer.close();
    const chunks = [];
    const reader = ds.readable.getReader();
    let total = 0;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.byteLength;
    }
    const out = new Uint8Array(total);
    let offset = 0;
    for (const ch of chunks) {
      out.set(ch, offset);
      offset += ch.byteLength;
    }
    return out;
  }

  async function unzipEntries(buffer) {
    const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    // Find End of Central Directory (0x06054b50)
    let eocd = -1;
    for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 65557); i--) {
      if (dv.getUint32(i, true) === 0x06054b50) {
        eocd = i;
        break;
      }
    }
    if (eocd < 0) throw new Error('Файл не является корректным XLSX/ZIP архивом.');
    const cdSize = dv.getUint32(eocd + 12, true);
    const cdOffset = dv.getUint32(eocd + 16, true);
    const entries = {};
    let pos = cdOffset;
    const dec = new TextDecoder('utf-8');
    while (pos < cdOffset + cdSize) {
      if (dv.getUint32(pos, true) !== 0x02014b50) break;
      const method = dv.getUint16(pos + 10, true);
      const compSize = dv.getUint32(pos + 20, true);
      const nameLen = dv.getUint16(pos + 28, true);
      const extraLen = dv.getUint16(pos + 30, true);
      const commentLen = dv.getUint16(pos + 32, true);
      const localOffset = dv.getUint32(pos + 42, true);
      const name = dec.decode(bytes.subarray(pos + 46, pos + 46 + nameLen));
      pos += 46 + nameLen + extraLen + commentLen;

      if (!name.endsWith('.xml')) continue;
      const lNameLen = dv.getUint16(localOffset + 26, true);
      const lExtraLen = dv.getUint16(localOffset + 28, true);
      const dataStart = localOffset + 30 + lNameLen + lExtraLen;
      const rawData = bytes.subarray(dataStart, dataStart + compSize);
      if (method === 0) {
        entries[name] = dec.decode(rawData);
      } else if (method === 8) {
        const inflated = await inflateRaw(rawData);
        entries[name] = dec.decode(inflated);
      }
    }
    return entries;
  }

  function decodeXmlEntities(str) {
    return String(str || '')
      .replace(/&amp;/g, '&')
      .replace(/&lt;/g, '<')
      .replace(/&gt;/g, '>')
      .replace(/&quot;/g, '"')
      .replace(/&apos;/g, "'")
      .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
      .replace(/&#x([0-9a-fA-F]+);/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
  }

  function colLettersToIdx(ref) {
    const m = /^([A-Z]+)/i.exec(ref || '');
    if (!m) return -1;
    let idx = 0;
    const s = m[1].toUpperCase();
    for (let i = 0; i < s.length; i++) {
      idx = idx * 26 + (s.charCodeAt(i) - 64);
    }
    return idx - 1;
  }

  async function parseXlsxRows(buffer) {
    const entries = await unzipEntries(buffer);
    const sharedStrings = [];
    if (entries['xl/sharedStrings.xml']) {
      const ssXml = entries['xl/sharedStrings.xml'];
      const siMatches = ssXml.match(/<si\b[^>]*>[\s\S]*?<\/si>/g) || [];
      for (const si of siMatches) {
        const tMatches = si.match(/<t\b[^>]*>([\s\S]*?)<\/t>/g) || [];
        const text = tMatches.map((t) => decodeXmlEntities(t.replace(/<[^>]+>/g, ''))).join('');
        sharedStrings.push(text);
      }
    }
    const sheetKey =
      entries['xl/worksheets/sheet1.xml']
        ? 'xl/worksheets/sheet1.xml'
        : Object.keys(entries).find((k) => /^xl\/worksheets\/sheet\d+\.xml$/i.test(k));
    if (!sheetKey) throw new Error('В XLSX файле не найден лист данных.');

    const sheetXml = entries[sheetKey];
    const rows = [];
    const rowMatches = sheetXml.match(/<row\b[^>]*>[\s\S]*?<\/row>/g) || [];
    for (const rowXml of rowMatches) {
      const rowArr = [];
      const cellMatches = rowXml.match(/<c\b[^>]*>[\s\S]*?<\/c>|<c\b[^>]*\/>/g) || [];
      for (const cellXml of cellMatches) {
        const refMatch = /\br="([^"]+)"/.exec(cellXml);
        const typeMatch = /\bt="([^"]+)"/.exec(cellXml);
        const cellType = typeMatch ? typeMatch[1] : '';
        const colIdx = refMatch ? colLettersToIdx(refMatch[1]) : rowArr.length;
        let val = '';
        if (cellType === 'inlineStr') {
          const tMatches = cellXml.match(/<t\b[^>]*>([\s\S]*?)<\/t>/g) || [];
          val = tMatches.map((t) => decodeXmlEntities(t.replace(/<[^>]+>/g, ''))).join('');
        } else {
          const vMatch = /<v\b[^>]*>([\s\S]*?)<\/v>/.exec(cellXml);
          if (vMatch) {
            const rawV = decodeXmlEntities(vMatch[1]);
            val = cellType === 's' ? (sharedStrings[Number(rawV)] || '') : rawV;
          }
        }
        if (colIdx >= 0) {
          while (rowArr.length < colIdx) rowArr.push('');
          rowArr[colIdx] = val.trim();
        }
      }
      if (rowArr.some((c) => c !== '')) rows.push(rowArr);
    }
    return { sep: 'xlsx', rows };
  }

  async function parseTableInput(input, fileName) {
    const isXlsx = fileName && /\.xlsx$/i.test(fileName);
    if (isXlsx) {
      return await parseXlsxRows(input);
    }
    if (input instanceof Uint8Array && input.length >= 2 && input[0] === 0x50 && input[1] === 0x4b) {
      return await parseXlsxRows(input);
    }
    const text = decodeTextBuffer(input);
    return parseCsvRows(text);
  }

  // =========================================================================
  // 2. TOOL 1: WB / OZON UNIT PROFIT CALCULATOR
  // =========================================================================

  function analyzeWbOzon(reportRows, cogsRows, options) {
    const opts = Object.assign({ taxMode: 'usn_income', taxRate: 6 }, options || {});
    const rep = rowsToObjects(reportRows, ['артикул', 'реализовано', 'sku']);
    const cogsMap = new Map();
    if (cogsRows && cogsRows.length) {
      const cg = rowsToObjects(cogsRows, ['артикул', 'себестоимость', 'sku']);
      for (const r of cg.records) {
        const sku = getField(r, ['артикул поставщика', 'артикул', 'sku']);
        if (!sku) continue;
        cogsMap.set(sku.trim(), {
          unitCogs: parseNum(getField(r, ['себестоимость', 'закупка', 'cogs'])),
          unitPack: parseNum(getField(r, ['упаковка', 'pack'])),
          extraAds: parseNum(getField(r, ['реклама', 'ads'])),
        });
      }
    }

    const skuMap = new Map();
    for (const r of rep.records) {
      const sku = getField(r, ['артикул поставщика', 'артикул', 'sku']);
      if (!sku) continue;
      const mp = getField(r, ['маркетплейс', 'мп', 'marketplace']) || 'WB/Ozon';
      const name = getField(r, ['наименование', 'товар', 'name']) || sku;
      const reason = getField(r, ['обоснование для оплаты', 'тип', 'операция', 'reason']).toLowerCase();
      const isReturn = reason.includes('возврат') || reason.includes('return');

      const qty = parseNum(getField(r, ['кол-во', 'количество', 'qty', 'шт']));
      const revenue = parseNum(getField(r, ['реализовано', 'выручка', 'продажи', 'revenue']));
      const commission = parseNum(getField(r, ['комиссия', 'commission']));
      const logistics = parseNum(getField(r, ['логистика', 'доставка', 'logistics']));
      const storage = parseNum(getField(r, ['хранение', 'storage']));
      const acquiring = parseNum(getField(r, ['эквайринг', 'acquiring']));
      const penalties = parseNum(getField(r, ['штрафы', 'penalties']));
      const ads = parseNum(getField(r, ['реклама', 'продвижение', 'ads']));

      const key = `${mp}::${sku}`;
      if (!skuMap.has(key)) {
        skuMap.set(key, {
          mp,
          sku,
          name,
          soldQty: 0,
          returnQty: 0,
          netRevenue: 0,
          commission: 0,
          logistics: 0,
          storage: 0,
          acquiring: 0,
          penalties: 0,
          ads: 0,
        });
      }
      const item = skuMap.get(key);
      if (isReturn) {
        item.returnQty += qty;
        item.netRevenue -= revenue;
        item.commission -= commission;
        item.logistics += logistics;
        item.storage += storage;
        item.acquiring += acquiring;
        item.penalties += penalties;
        item.ads += ads;
      } else {
        item.soldQty += qty;
        item.netRevenue += revenue;
        item.commission += commission;
        item.logistics += logistics;
        item.storage += storage;
        item.acquiring += acquiring;
        item.penalties += penalties;
        item.ads += ads;
      }
    }

    const rate = Number(opts.taxRate) / 100;
    const items = [];
    let totalSold = 0;
    let totalReturns = 0;
    let totalNetQty = 0;
    let totalNetRevenue = 0;
    let totalMpFees = 0;
    let totalMpPayout = 0;
    let totalCogs = 0;
    let totalTax = 0;
    let totalProfit = 0;
    let confirmedProfit = 0;
    let unconfirmedProfit = 0;
    let missingCogsCount = 0;
    let lossCount = 0;
    let lowMarginCount = 0;

    for (const item of skuMap.values()) {
      const netQty = item.soldQty - item.returnQty;
      const buybackPct = item.soldQty > 0 ? (netQty / item.soldQty) * 100 : 0;
      const cg = cogsMap.get(item.sku);
      const hasCogs = Boolean(cg);
      const adsTotal = item.ads + (cg ? cg.extraAds : 0);
      const mpFees = item.commission + item.logistics + item.storage + item.acquiring + item.penalties + adsTotal;
      const mpPayout = item.netRevenue - mpFees;
      const cogsTotal = hasCogs ? netQty * (cg.unitCogs + cg.unitPack) : 0;

      let tax = 0;
      if (opts.taxMode === 'usn_profit') {
        const profitBase = Math.max(0, mpPayout - cogsTotal);
        tax = Math.max(profitBase * rate, Math.max(0, item.netRevenue) * 0.01);
      } else {
        tax = Math.max(0, item.netRevenue) * rate;
      }

      const netProfit = mpPayout - cogsTotal - tax;
      const marginPct = item.netRevenue > 0 ? (netProfit / item.netRevenue) * 100 : 0;
      const drrPct = item.netRevenue > 0 ? (adsTotal / item.netRevenue) * 100 : 0;

      let status = 'ok';
      let statusLabel = 'Норма';
      if (!hasCogs) {
        status = 'missing_cogs';
        statusLabel = 'Нет закупки';
        missingCogsCount++;
        unconfirmedProfit += netProfit;
      } else if (netProfit < 0) {
        status = 'loss_making';
        statusLabel = 'Убыток';
        lossCount++;
        confirmedProfit += netProfit;
      } else if (marginPct < 15) {
        status = 'low_margin';
        statusLabel = 'Низкая маржа';
        lowMarginCount++;
        confirmedProfit += netProfit;
      } else {
        confirmedProfit += netProfit;
      }

      totalSold += item.soldQty;
      totalReturns += item.returnQty;
      totalNetQty += netQty;
      totalNetRevenue += item.netRevenue;
      totalMpFees += mpFees;
      totalMpPayout += mpPayout;
      totalCogs += cogsTotal;
      totalTax += tax;
      totalProfit += netProfit;

      items.push({
        mp: item.mp,
        sku: item.sku,
        name: item.name,
        status,
        statusLabel,
        soldQty: item.soldQty,
        returnQty: item.returnQty,
        netQty,
        buybackPct: round2(buybackPct),
        netRevenue: round2(item.netRevenue),
        commission: round2(item.commission),
        logistics: round2(item.logistics),
        storage: round2(item.storage),
        acquiring: round2(item.acquiring),
        penalties: round2(item.penalties),
        ads: round2(adsTotal),
        mpFees: round2(mpFees),
        mpPayout: round2(mpPayout),
        cogsTotal: round2(cogsTotal),
        tax: round2(tax),
        netProfit: round2(netProfit),
        marginPct: round2(marginPct),
        drrPct: round2(drrPct),
      });
    }

    items.sort((a, b) => a.netProfit - b.netProfit);

    return {
      summary: {
        skuCount: items.length,
        totalSold,
        totalReturns,
        totalNetQty,
        totalNetRevenue: round2(totalNetRevenue),
        totalMpFees: round2(totalMpFees),
        totalMpPayout: round2(totalMpPayout),
        totalCogs: round2(totalCogs),
        totalTax: round2(totalTax),
        totalProfit: round2(totalProfit),
        confirmedProfit: round2(confirmedProfit),
        unconfirmedProfit: round2(unconfirmedProfit),
        marginPct: totalNetRevenue > 0 ? round2((totalProfit / totalNetRevenue) * 100) : 0,
        missingCogsCount,
        lossCount,
        lowMarginCount,
      },
      items,
    };
  }

  // =========================================================================
  // 3. TOOL 2: YANDEX DIRECT WASTE AUDIT
  // =========================================================================

  function analyzeDirect(rows, options) {
    const opts = Object.assign({ wasteThreshold: 500, targetCpa: 1500 }, options || {});
    const parsed = rowsToObjects(rows, ['поисковый запрос', 'запрос', 'query', 'кампания']);

    let totalCost = 0;
    let totalClicks = 0;
    let totalConv = 0;
    let wasteCost = 0;
    const wasteRows = [];
    const highCpaRows = [];
    const utmErrors = [];
    const queryCampaigns = new Map();
    const convTokens = new Set();
    const wasteTokenList = [];
    const validRows = [];

    for (const r of parsed.records) {
      const campaign = getField(r, ['кампания', 'campaign']);
      const query = getField(r, ['поисковый запрос', 'запрос', 'query']);
      if (!query || /^итого/i.test(campaign) || /^total/i.test(campaign)) continue;

      const shows = parseNum(getField(r, ['показы', 'impressions', 'shows']));
      const clicks = parseNum(getField(r, ['клики', 'clicks']));
      const cost = parseNum(getField(r, ['расход', 'cost', 'бюджет']));
      const conv = parseNum(getField(r, ['конверсии', 'цели', 'conversions']));
      const url = getField(r, ['url', 'ссылка', 'посадочная']);

      validRows.push({ campaign, query, shows, clicks, cost, conv, url });
      totalCost += cost;
      totalClicks += clicks;
      totalConv += conv;

      const normQ = query.toLowerCase().replace(/\s+/g, ' ').trim();
      if (!queryCampaigns.has(normQ)) {
        queryCampaigns.set(normQ, { query, campaigns: new Set(), cost: 0, conv: 0 });
      }
      const qc = queryCampaigns.get(normQ);
      qc.campaigns.add(campaign);
      qc.cost += cost;
      qc.conv += conv;

      const tokens = normQ.split(/[^a-zа-яё0-9]+/i).filter((t) => t.length >= 3);
      if (conv > 0) {
        for (const t of tokens) convTokens.add(t);
      }

      if (conv === 0 && cost >= Number(opts.wasteThreshold)) {
        wasteCost += cost;
        const cpc = clicks > 0 ? cost / clicks : 0;
        wasteRows.push({ campaign, query, clicks, cost: round2(cost), cpc: round2(cpc) });
        for (const t of tokens) wasteTokenList.push(t);
      }

      if (conv > 0) {
        const cpa = cost / conv;
        if (cpa > Number(opts.targetCpa)) {
          highCpaRows.push({ campaign, query, cost: round2(cost), conv, cpa: round2(cpa) });
        }
      }

      if (url && /^https?:\/\//i.test(url)) {
        const missing = [];
        if (!/[?&]utm_source=/i.test(url)) missing.push('utm_source');
        if (!/[?&]utm_medium=/i.test(url)) missing.push('utm_medium');
        if (!/[?&]utm_campaign=/i.test(url)) missing.push('utm_campaign');
        if (missing.length) {
          utmErrors.push({ campaign, query, url, missing });
        }
      }
    }

    const crossDups = [];
    for (const qc of queryCampaigns.values()) {
      if (qc.campaigns.size > 1) {
        crossDups.push({
          query: qc.query,
          campaigns: Array.from(qc.campaigns),
          cost: round2(qc.cost),
          conv: qc.conv,
        });
      }
    }

    const safeNegatives = Array.from(new Set(wasteTokenList.filter((t) => !convTokens.has(t)))).sort();
    wasteRows.sort((a, b) => b.cost - a.cost);
    highCpaRows.sort((a, b) => b.cpa - a.cpa);

    return {
      summary: {
        rowCount: validRows.length,
        totalCost: round2(totalCost),
        totalClicks,
        totalConv,
        avgCpa: totalConv > 0 ? round2(totalCost / totalConv) : 0,
        wasteCost: round2(wasteCost),
        wastePct: totalCost > 0 ? round2((wasteCost / totalCost) * 100) : 0,
        wasteCount: wasteRows.length,
        highCpaCount: highCpaRows.length,
        crossDupCount: crossDups.length,
        utmErrorCount: utmErrors.length,
      },
      wasteRows,
      highCpaRows,
      crossDups,
      utmErrors,
      safeNegatives,
    };
  }

  // =========================================================================
  // 4. TOOL 3: USN + NDS 2026 OPTIMIZER
  // =========================================================================

  function parseMonthKey(dateStr) {
    const s = String(dateStr || '').trim();
    let m = /^(\d{4})-(\d{2})/.exec(s);
    if (m) return `${m[1]}-${m[2]}`;
    m = /^(\d{2})\.(\d{2})\.(\d{4})/.exec(s);
    if (m) return `${m[3]}-${m[2]}`;
    return '2026-01';
  }

  function analyzeUsn2026(rows, options) {
    const opts = Object.assign({ usnIncomeRate: 6, usnProfitRate: 15, baseVatRate: 22 }, options || {});
    const parsed = rowsToObjects(rows, ['дата', 'тип операции', 'сумма']);

    const monthMap = new Map();
    for (const r of parsed.records) {
      const dt = getField(r, ['дата', 'date']);
      const opType = getField(r, ['тип операции', 'тип', 'вид', 'type']).toLowerCase();
      const amount = parseNum(getField(r, ['сумма', 'amount']));
      const inputVat = parseNum(getField(r, ['входящий ндс', 'ндс', 'input_vat']));
      if (!amount && !inputVat) continue;

      const mk = parseMonthKey(dt);
      if (!monthMap.has(mk)) {
        monthMap.set(mk, { month: mk, income: 0, expense: 0, inputVat: 0 });
      }
      const m = monthMap.get(mk);
      if (opType.includes('доход') || opType.includes('приход') || opType.includes('income')) {
        m.income += amount;
      } else {
        m.expense += amount;
        m.inputVat += inputVat;
      }
    }

    const months = Array.from(monthMap.values()).sort((a, b) => a.month.localeCompare(b.month));
    let cumIncome = 0;
    let totalIncome = 0;
    let totalExpense = 0;
    let totalInputVat = 0;
    let crossed20mMonth = null;
    let crossed272mMonth = null;
    let crossed490mMonth = null;

    let taxableRevenue = 0;
    let taxableInputVat = 0;

    for (const m of months) {
      const vatActiveThisMonth = crossed20mMonth !== null;
      if (vatActiveThisMonth) {
        taxableRevenue += m.income;
        taxableInputVat += m.inputVat;
      }
      cumIncome += m.income;
      totalIncome += m.income;
      totalExpense += m.expense;
      totalInputVat += m.inputVat;
      m.cumIncome = round2(cumIncome);
      m.events = [];
      if (crossed20mMonth === null && cumIncome > 20000000) {
        crossed20mMonth = m.month;
        m.events.push('Превышен порог 20 млн руб. (НДС со следующего месяца)');
      }
      if (crossed272mMonth === null && cumIncome > 272500000) {
        crossed272mMonth = m.month;
        m.events.push('Превышен порог 272.5 млн руб. (НДС 7%)');
      }
      if (crossed490mMonth === null && cumIncome > 490500000) {
        crossed490mMonth = m.month;
        m.events.push('Превышен лимит УСН 490.5 млн руб.');
      }
    }

    const u6 = Number(opts.usnIncomeRate) / 100;
    const u15 = Number(opts.usnProfitRate) / 100;
    const baseVat = Number(opts.baseVatRate);

    const vatVariants = [
      {
        code: 'vat_0',
        label: 'НДС 0% (Освобождение)',
        available: crossed20mMonth === null,
        reason: crossed20mMonth ? 'Превышен порог освобождения 20 млн руб.' : '',
        vatPayable: 0,
        outputVat: 0,
        deductibleInputVat: 0,
      },
      {
        code: 'vat_5',
        label: 'НДС 5% (без вычета)',
        available: crossed272mMonth === null && crossed490mMonth === null,
        reason: crossed272mMonth ? 'Превышен порог 272.5 млн руб.' : '',
        vatPayable: round2((taxableRevenue * 5) / 105),
        outputVat: round2((taxableRevenue * 5) / 105),
        deductibleInputVat: 0,
      },
      {
        code: 'vat_7',
        label: 'НДС 7% (без вычета)',
        available: crossed490mMonth === null,
        reason: crossed490mMonth ? 'Превышен лимит УСН 490.5 млн руб.' : '',
        vatPayable: round2((taxableRevenue * 7) / 107),
        outputVat: round2((taxableRevenue * 7) / 107),
        deductibleInputVat: 0,
      },
      {
        code: `vat_${baseVat}`,
        label: `НДС ${baseVat}% (с вычетом входящего НДС)`,
        available: crossed490mMonth === null,
        reason: crossed490mMonth ? 'Превышен лимит УСН 490.5 млн руб.' : '',
        vatPayable: round2(Math.max(0, (taxableRevenue * baseVat) / (100 + baseVat) - taxableInputVat)),
        outputVat: round2((taxableRevenue * baseVat) / (100 + baseVat)),
        deductibleInputVat: round2(taxableInputVat),
      },
    ];

    const regimes = [];
    for (const usn of [
      { code: 'usn_6', label: `УСН ${opts.usnIncomeRate}% (Доходы)`, isProfit: false },
      { code: 'usn_15', label: `УСН ${opts.usnProfitRate}% (Доходы - Расходы)`, isProfit: true },
    ]) {
      for (const vv of vatVariants) {
        const incomeExclVat = totalIncome - vv.outputVat;
        const expenseExclVat = totalExpense - vv.deductibleInputVat;
        let usnTax = 0;
        if (!usn.isProfit) {
          usnTax = round2(Math.max(0, incomeExclVat * u6));
        } else {
          const baseProfit = Math.max(0, incomeExclVat - expenseExclVat);
          usnTax = round2(Math.max(baseProfit * u15, incomeExclVat * 0.01));
        }
        const totalTax = round2(usnTax + vv.vatPayable);
        const effRate = totalIncome > 0 ? round2((totalTax / totalIncome) * 100) : 0;
        regimes.push({
          id: `${usn.code}_${vv.code}`,
          usnLabel: usn.label,
          vatLabel: vv.label,
          available: vv.available,
          reason: vv.reason,
          usnTax,
          vatTax: vv.vatPayable,
          totalTax,
          effRate,
        });
      }
    }

    const ausnAvailable = totalIncome <= 60000000;
    const ausn8Tax = round2(Math.max(0, totalIncome * 0.08));
    regimes.push({
      id: 'ausn_8_vat_0',
      usnLabel: 'АУСН 8% (Доходы, до 5 сотр.)',
      vatLabel: 'НДС 0% (лимит 60 млн руб.)',
      available: ausnAvailable,
      reason: ausnAvailable ? '' : 'Превышен лимит АУСН 60 млн руб.',
      usnTax: ausn8Tax,
      vatTax: 0,
      totalTax: ausn8Tax,
      effRate: totalIncome > 0 ? round2((ausn8Tax / totalIncome) * 100) : 0,
    });
    const ausn20Tax = round2(Math.max(totalIncome * 0.03, Math.max(0, totalIncome - totalExpense) * 0.20));
    regimes.push({
      id: 'ausn_20_vat_0',
      usnLabel: 'АУСН 20% (Доходы - Расходы, мин. 3%)',
      vatLabel: 'НДС 0% (лимит 60 млн руб.)',
      available: ausnAvailable,
      reason: ausnAvailable ? '' : 'Превышен лимит АУСН 60 млн руб.',
      usnTax: ausn20Tax,
      vatTax: 0,
      totalTax: ausn20Tax,
      effRate: totalIncome > 0 ? round2((ausn20Tax / totalIncome) * 100) : 0,
    });

    const availableRegimes = regimes.filter((r) => r.available);
    availableRegimes.sort((a, b) => a.totalTax - b.totalTax);
    const best = availableRegimes[0] || regimes[0];
    const worst = availableRegimes[availableRegimes.length - 1] || regimes[0];
    const maxSavings = best && worst ? round2(worst.totalTax - best.totalTax) : 0;

    return {
      summary: {
        monthCount: months.length,
        totalIncome: round2(totalIncome),
        totalExpense: round2(totalExpense),
        totalInputVat: round2(totalInputVat),
        taxableRevenue: round2(taxableRevenue),
        crossed20mMonth,
        crossed272mMonth,
        crossed490mMonth,
        recommended: best,
        maxSavings,
      },
      months,
      regimes,
    };
  }

  // =========================================================================
  // 5. TOOL 4: AVITO AUTOLOAD FEED AUDIT (XML)
  // =========================================================================

  function extractTag(block, tag) {
    const re = new RegExp(`<${tag}\\b[^>]*>([\\s\\S]*?)<\\/${tag}>`, 'i');
    const m = re.exec(block);
    return m ? decodeXmlEntities(m[1]).trim() : '';
  }

  function analyzeAvitoXml(xmlText, options) {
    const opts = Object.assign({ maxTitleLen: 50 }, options || {});
    const adBlocks = xmlText.match(/<Ad\b[^>]*>[\s\S]*?<\/Ad>/gi) || [];
    const ads = adBlocks.map((block, idx) => {
      const id = extractTag(block, 'Id');
      const category = extractTag(block, 'Category');
      const title = extractTag(block, 'Title');
      const description = extractTag(block, 'Description');
      const priceRaw = extractTag(block, 'Price');
      const address = extractTag(block, 'Address');
      const images = (block.match(/<Image\b[^>]*url="([^"]+)"/gi) || []).length;
      return { idx: idx + 1, id, category, title, description, priceRaw, address, images };
    });

    const idCounts = new Map();
    const titleAddrMap = new Map();
    for (const ad of ads) {
      if (ad.id) idCounts.set(ad.id, (idCounts.get(ad.id) || 0) + 1);
      if (ad.title && ad.address) {
        const key = `${ad.title.toLowerCase()}||${ad.address.toLowerCase()}`;
        if (!titleAddrMap.has(key)) titleAddrMap.set(key, []);
        titleAddrMap.get(key).push(ad.id || `#${ad.idx}`);
      }
    }

    const phoneRe = /(\+7|8)[\s\-()]*\d{3}[\s\-()]*\d{3}[\s\-]*\d{2}[\s\-]*\d{2}/;
    const urlRe = /(https?:\/\/[^\s<]+|t\.me\/[^\s<]+|wa\.me\/[^\s<]+|www\.[^\s<]+)/i;

    const results = [];
    const issueCounts = new Map();
    let validCount = 0;
    let totalViolations = 0;

    function addIssue(list, code, msg) {
      list.push({ code, msg });
      issueCounts.set(code, (issueCounts.get(code) || 0) + 1);
      totalViolations++;
    }

    for (const ad of ads) {
      const issues = [];
      if (!ad.id) addIssue(issues, 'missing_id', 'Пустой Id объявления');
      else if (idCounts.get(ad.id) > 1) addIssue(issues, 'duplicate_id', `Дублирующийся Id '${ad.id}' (${idCounts.get(ad.id)} шт.)`);

      if (!ad.category) addIssue(issues, 'missing_category', 'Пустая обязательная категория (Category)');
      if (!ad.title) addIssue(issues, 'missing_title', 'Пустой заголовок (Title)');
      else if (ad.title.length > opts.maxTitleLen) {
        addIssue(issues, 'title_too_long', `Заголовок длиннее ${opts.maxTitleLen} символов (${ad.title.length})`);
      }

      if (!ad.description) {
        addIssue(issues, 'missing_description', 'Пустое описание (Description)');
      } else {
        if (phoneRe.test(ad.description)) {
          addIssue(issues, 'prohibited_phone_in_description', 'Телефон в тексте описания (риск отклонения)');
        }
        const um = urlRe.exec(ad.description);
        if (um) {
          addIssue(issues, 'prohibited_url_in_description', `Внешняя ссылка в описании: ${um[0]}`);
        }
      }

      const priceNum = parseNum(ad.priceRaw);
      if (!ad.priceRaw || priceNum <= 0) {
        addIssue(issues, 'invalid_price', `Некорректная цена: '${ad.priceRaw}'`);
      }

      if (ad.images === 0) {
        addIssue(issues, 'missing_images', 'Нет изображений (<Images>/<Image>)');
      }

      if (ad.title && ad.address) {
        const key = `${ad.title.toLowerCase()}||${ad.address.toLowerCase()}`;
        const dups = titleAddrMap.get(key) || [];
        if (dups.length > 1) {
          addIssue(issues, 'duplicate_title_address', `Риск спам-дубля Title+Address (${dups.join(', ')})`);
        }
      }

      if (issues.length === 0) validCount++;
      results.push({
        idx: ad.idx,
        id: ad.id || `#${ad.idx}`,
        title: ad.title || '(без заголовка)',
        price: round2(priceNum),
        images: ad.images,
        issues,
      });
    }

    return {
      summary: {
        totalAds: ads.length,
        validCount,
        errorAdsCount: ads.length - validCount,
        totalViolations,
      },
      issueCounts: Array.from(issueCounts.entries()).sort((a, b) => b[1] - a[1]),
      results,
    };
  }

  // =========================================================================
  // 6. TOOL 5: RU COUNTERPARTY REKVIZITY AUDIT (INN / KPP / OGRN / BIK / RS / KS)
  // =========================================================================

  function checkInn(inn) {
    if (!/^\d{10}$|^\d{12}$/.test(inn)) return 'invalid_inn_format';
    const d = inn.split('').map(Number);
    if (d.length === 10) {
      const w = [2, 4, 10, 3, 5, 9, 4, 6, 8];
      const ctrl = (w.reduce((s, wi, i) => s + wi * d[i], 0) % 11) % 10;
      return ctrl === d[9] ? null : 'invalid_inn_checksum';
    }
    const w11 = [7, 2, 4, 10, 3, 5, 9, 4, 6, 8];
    const w12 = [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8];
    const c11 = (w11.reduce((s, wi, i) => s + wi * d[i], 0) % 11) % 10;
    const c12 = (w12.reduce((s, wi, i) => s + wi * d[i], 0) % 11) % 10;
    return c11 === d[10] && c12 === d[11] ? null : 'invalid_inn_checksum';
  }

  function checkOgrn(ogrn) {
    if (!ogrn) return null;
    if (/^\d{13}$/.test(ogrn)) {
      const base = BigInt(ogrn.slice(0, 12));
      const ctrl = Number((base % 11n) % 10n);
      return ctrl === Number(ogrn[12]) ? null : 'invalid_ogrn_checksum';
    }
    if (/^\d{15}$/.test(ogrn)) {
      const base = BigInt(ogrn.slice(0, 14));
      const ctrl = Number((base % 13n) % 10n);
      return ctrl === Number(ogrn[14]) ? null : 'invalid_ogrn_checksum';
    }
    return 'invalid_ogrn_format';
  }

  function checkBankAccount(acc, prefix3) {
    if (!/^\d{20}$/.test(acc)) return false;
    const s = prefix3 + acc;
    const w = [7, 1, 3, 7, 1, 3, 7, 1, 3, 7, 1, 3, 7, 1, 3, 7, 1, 3, 7, 1, 3, 7, 1];
    let sum = 0;
    for (let i = 0; i < 23; i++) {
      sum += (Number(s[i]) * w[i]) % 10;
    }
    return sum % 10 === 0;
  }

  const REKVIZITY_LABELS = {
    invalid_inn_format: 'Неверная длина ИНН',
    invalid_inn_checksum: 'Ошибка контрольной суммы ИНН',
    invalid_kpp_format: 'Неверный формат КПП (нужно 9 цифр)',
    invalid_ogrn_format: 'Неверная длина ОГРН/ОГРНИП',
    invalid_ogrn_checksum: 'Ошибка контрольной суммы ОГРН',
    invalid_bik_format: 'Неверный БИК (9 цифр, начинается с 04)',
    invalid_account_format: 'Неверная длина Р/С (нужно 20 цифр)',
    invalid_account_checksum: 'Ошибка ключа Р/С по БИК',
    account_missing_valid_bik: 'Невозможно проверить Р/С без валидного БИК',
    invalid_corr_account_format: 'Неверная длина К/С (нужно 20 цифр)',
    invalid_corr_account_checksum: 'Ошибка ключа К/С по БИК',
    corr_account_missing_valid_bik: 'Невозможно проверить К/С без валидного БИК',
    duplicate_inn: 'Дубликат ИНН в реестре',
    duplicate_account: 'Дубликат Р/С в реестре',
  };

  function analyzeRekvizity(rows) {
    const parsed = rowsToObjects(rows, ['инн', 'наименование', 'бик', 'inn']);
    const innCounts = new Map();
    const rsCounts = new Map();

    const prepared = parsed.records.map((r) => {
      const name = getField(r, ['наименование', 'контрагент', 'организация', 'name']) || `Строка ${r.__row}`;
      const inn = getField(r, ['инн', 'inn']).replace(/\D/g, '');
      const kpp = getField(r, ['кпп', 'kpp']).replace(/\D/g, '');
      const ogrn = getField(r, ['огрн', 'огрнип', 'ogrn']).replace(/\D/g, '');
      const bik = getField(r, ['бик', 'bik']).replace(/\D/g, '');
      const rs = getField(r, ['р/с', 'расчетный счет', 'рс', 'rs', 'account']).replace(/\D/g, '');
      const ks = getField(r, ['к/с', 'корр счет', 'кс', 'ks', 'corr']).replace(/\D/g, '');
      if (inn) innCounts.set(inn, (innCounts.get(inn) || 0) + 1);
      if (rs) rsCounts.set(rs, (rsCounts.get(rs) || 0) + 1);
      return { row: r.__row, name, inn, kpp, ogrn, bik, rs, ks };
    });

    const results = [];
    let okCount = 0;
    let errCount = 0;

    for (const item of prepared) {
      const errors = [];
      const innErr = checkInn(item.inn);
      if (innErr) errors.push(innErr);

      if (item.inn.length === 10 || item.kpp) {
        if (item.kpp && !/^\d{9}$/.test(item.kpp)) errors.push('invalid_kpp_format');
        else if (item.inn.length === 10 && !item.kpp) errors.push('invalid_kpp_format');
      }

      const ogrnErr = checkOgrn(item.ogrn);
      if (ogrnErr) errors.push(ogrnErr);

      const bikValid = /^04\d{7}$/.test(item.bik);
      if (item.bik && !bikValid) errors.push('invalid_bik_format');

      if (item.rs) {
        if (!/^\d{20}$/.test(item.rs)) errors.push('invalid_account_format');
        else if (!bikValid) errors.push('account_missing_valid_bik');
        else if (!checkBankAccount(item.rs, item.bik.slice(6, 9))) errors.push('invalid_account_checksum');
      }

      if (item.ks) {
        if (!/^\d{20}$/.test(item.ks)) errors.push('invalid_corr_account_format');
        else if (!bikValid) errors.push('corr_account_missing_valid_bik');
        else if (!checkBankAccount(item.ks, '0' + item.bik.slice(4, 6))) errors.push('invalid_corr_account_checksum');
      }

      if (item.inn && innCounts.get(item.inn) > 1) errors.push('duplicate_inn');
      if (item.rs && rsCounts.get(item.rs) > 1) errors.push('duplicate_account');

      if (errors.length === 0) okCount++;
      else errCount++;

      results.push({
        row: item.row,
        name: item.name,
        inn: item.inn,
        bik: item.bik,
        rs: item.rs,
        errors,
        errorLabels: errors.map((e) => REKVIZITY_LABELS[e] || e),
      });
    }

    const dupInnCount = Array.from(innCounts.values()).filter((c) => c > 1).length;
    const dupRsCount = Array.from(rsCounts.values()).filter((c) => c > 1).length;

    return {
      summary: {
        total: results.length,
        okCount,
        errCount,
        dupInnCount,
        dupRsCount,
      },
      results,
    };
  }

  // =========================================================================
  // 7. TOOL 6: UPD / INVOICE <-> BANK STATEMENT RECONCILE
  // =========================================================================

  function normDocNum(s) {
    return String(s || '').toLowerCase().replace(/[^a-zа-яё0-9]/gi, '');
  }

  function purposeContainsDoc(purpose, docNum) {
    const pLow = String(purpose || '').toLowerCase();
    const dLow = String(docNum || '').toLowerCase().trim();
    if (!dLow) return false;
    if (pLow.includes(dLow)) return true;
    const digits = dLow.replace(/\D/g, '');
    if (digits.length >= 3) {
      const re = new RegExp(`(^|\\D)${digits}(\\D|$)`);
      if (re.test(pLow)) return true;
    }
    return false;
  }

  function analyzeUpdBank(docsRows, bankRows) {
    const dParsed = rowsToObjects(docsRows, ['номер документа', 'контрагент', 'сумма']);
    const bParsed = rowsToObjects(bankRows, ['номер п/п', 'назначение платежа', 'сумма']);

    const docs = dParsed.records.map((r, i) => {
      const dirRaw = getField(r, ['направление', 'direction']).toLowerCase();
      const dir = dirRaw.includes('расход') || dirRaw.includes('out') ? 'out' : 'in';
      return {
        uid: i,
        row: r.__row,
        docNum: getField(r, ['номер документа', 'документ', 'номер']),
        date: getField(r, ['дата документа', 'дата']),
        type: getField(r, ['тип документа', 'тип']) || 'УПД',
        counterparty: getField(r, ['контрагент', 'организация']),
        inn: getField(r, ['инн', 'inn']).replace(/\D/g, ''),
        amount: Math.abs(parseNum(getField(r, ['сумма с ндс', 'сумма']))),
        dir,
        matched: false,
      };
    });

    const payments = bParsed.records.map((r, i) => {
      const rawAmt = parseNum(getField(r, ['сумма', 'amount']));
      const dir = rawAmt < 0 ? 'out' : 'in';
      return {
        uid: i,
        row: r.__row,
        ppNum: getField(r, ['номер п/п', 'п/п', 'номер']),
        date: getField(r, ['дата операции', 'дата']),
        counterparty: getField(r, ['контрагент', 'плательщик']),
        inn: getField(r, ['инн', 'inn']).replace(/\D/g, ''),
        amount: Math.abs(rawAmt),
        dir,
        purpose: getField(r, ['назначение платежа', 'назначение']),
        matched: false,
      };
    });

    const matchedGroups = [];
    const partialItems = [];

    // Pass 1: exact 1-to-1 (same dir, same INN/counterparty, ref in purpose, exact amount)
    for (const d of docs) {
      if (d.matched) continue;
      for (const p of payments) {
        if (p.matched || p.dir !== d.dir) continue;
        const sameCp = (d.inn && p.inn && d.inn === p.inn) || d.counterparty === p.counterparty;
        if (sameCp && Math.abs(d.amount - p.amount) < 0.01 && purposeContainsDoc(p.purpose, d.docNum)) {
          d.matched = true;
          p.matched = true;
          matchedGroups.push({
            matchType: '1-к-1 (точное совпадение)',
            docs: [d.docNum],
            payments: [p.ppNum],
            counterparty: d.counterparty,
            docSum: round2(d.amount),
            paySum: round2(p.amount),
          });
          break;
        }
      }
    }

    // Pass 2: Consolidated 1 payment -> N docs (same dir + same INN)
    for (const p of payments) {
      if (p.matched) continue;
      const candDocs = docs.filter(
        (d) => !d.matched && d.dir === p.dir && ((d.inn && d.inn === p.inn) || d.counterparty === p.counterparty)
      );
      if (candDocs.length >= 2) {
        const refDocs = candDocs.filter((d) => purposeContainsDoc(p.purpose, d.docNum));
        const group = refDocs.length >= 2 ? refDocs : candDocs;
        const sumDocs = round2(group.reduce((s, d) => s + d.amount, 0));
        if (Math.abs(sumDocs - p.amount) < 0.01) {
          p.matched = true;
          group.forEach((d) => (d.matched = true));
          matchedGroups.push({
            matchType: '1 платеж -> несколько документов',
            docs: group.map((d) => d.docNum),
            payments: [p.ppNum],
            counterparty: p.counterparty,
            docSum: sumDocs,
            paySum: round2(p.amount),
          });
        }
      }
    }

    // Pass 3: Split N payments -> 1 doc (same dir + same INN)
    for (const d of docs) {
      if (d.matched) continue;
      const candPays = payments.filter(
        (p) => !p.matched && p.dir === d.dir && ((d.inn && d.inn === p.inn) || d.counterparty === p.counterparty)
      );
      if (candPays.length >= 2) {
        const refPays = candPays.filter((p) => purposeContainsDoc(p.purpose, d.docNum));
        const group = refPays.length >= 2 ? refPays : candPays;
        const sumPays = round2(group.reduce((s, p) => s + p.amount, 0));
        if (Math.abs(sumPays - d.amount) < 0.01) {
          d.matched = true;
          group.forEach((p) => (p.matched = true));
          matchedGroups.push({
            matchType: 'Несколько платежей -> 1 документ',
            docs: [d.docNum],
            payments: group.map((p) => p.ppNum),
            counterparty: d.counterparty,
            docSum: round2(d.amount),
            paySum: sumPays,
          });
        }
      }
    }

    // Pass 4: Partial payment / overpayment (reference match)
    for (const d of docs) {
      if (d.matched) continue;
      const refPays = payments.filter(
        (p) =>
          !p.matched &&
          p.dir === d.dir &&
          ((d.inn && d.inn === p.inn) || d.counterparty === p.counterparty) &&
          purposeContainsDoc(p.purpose, d.docNum)
      );
      if (refPays.length) {
        const sumPays = round2(refPays.reduce((s, p) => s + p.amount, 0));
        d.matched = true;
        refPays.forEach((p) => (p.matched = true));
        partialItems.push({
          status: sumPays < d.amount ? 'Частично оплачен' : 'Переплата',
          docNum: d.docNum,
          date: d.date,
          counterparty: d.counterparty,
          docSum: round2(d.amount),
          paySum: sumPays,
          diff: round2(sumPays - d.amount),
          payments: refPays.map((p) => p.ppNum),
        });
      }
    }

    const unpaidDocs = docs.filter((d) => !d.matched);
    const unidentifiedPayments = payments.filter((p) => !p.matched);

    const totalDocsSum = round2(docs.reduce((s, d) => s + d.amount, 0));
    const totalBankSum = round2(payments.reduce((s, p) => s + p.amount, 0));
    const reconciledSum = round2(matchedGroups.reduce((s, g) => s + g.paySum, 0));
    const unpaidSum = round2(unpaidDocs.reduce((s, d) => s + d.amount, 0));
    const unidentifiedSum = round2(unidentifiedPayments.reduce((s, p) => s + p.amount, 0));

    return {
      summary: {
        docsCount: docs.length,
        totalDocsSum,
        bankCount: payments.length,
        totalBankSum,
        matchedGroupsCount: matchedGroups.length,
        reconciledSum,
        partialCount: partialItems.length,
        unpaidCount: unpaidDocs.length,
        unpaidSum,
        unidentifiedCount: unidentifiedPayments.length,
        unidentifiedSum,
      },
      matchedGroups,
      partialItems,
      unpaidDocs,
      unidentifiedPayments,
    };
  }

  // =========================================================================
  // 8. EMBEDDED DEMO DATASETS (EXACT REAL EXAMPLES FROM REPO)
  // =========================================================================

  const DEMOS = {
    wb_report: `Маркетплейс;Артикул поставщика;Наименование;Обоснование для оплаты;Кол-во;Реализовано;Комиссия;Логистика;Хранение;Эквайринг;Штрафы;Реклама
WB;WB-HOODIE-BLK;Худи оверсайз черное;Продажа;50;150 000,00;33 000,00;7 500,00;1 800,00;2 250,00;0,00;8 000,00
WB;WB-HOODIE-BLK;Худи оверсайз черное;Возврат;5;15 000,00;3 300,00;1 200,00;0,00;0,00;0,00;0,00
WB;WB-DRESS-RED;Платье вечернее красное;Продажа;40;160 000,00;38 400,00;12 000,00;3 200,00;2 400,00;1 500,00;22 000,00
WB;WB-DRESS-RED;Платье вечернее красное;Возврат;24;96 000,00;23 040,00;9 600,00;0,00;0,00;0,00;0,00
Ozon;OZ-THERMOS-01;Термос стальной 1л;Продажа;30;54 000,00;9 720,00;5 400,00;900,00;810,00;0,00;4 500,00
Ozon;OZ-MUG-NEW;Термокружка 450мл;Продажа;10;12 000,00;2 160,00;1 500,00;100,00;180,00;0,00;500,00`,

    wb_cogs: `Артикул поставщика;Себестоимость;Упаковка;Реклама
WB-HOODIE-BLK;1 050,00;50,00;0,00
WB-DRESS-RED;1 200,00;80,00;0,00
OZ-THERMOS-01;800,00;60,00;0,00`,

    direct: `Статистика по поисковым запросам (синтетический пример)
Период: 01.03.2026 - 31.03.2026;Валюта: RUB
Кампания;Поисковый запрос;Показы;Клики;Расход (руб.);Конверсии;URL
Поиск_Окна_Москва;пластиковые окна купить москва;1200;95;4200,00;6;https://okna-primer.ru/catalog?utm_source=yandex&utm_medium=cpc&utm_campaign=search_msk
Поиск_Окна_Москва;окна пвх своими руками инструкция бесплатно;840;42;1850,50;0;https://okna-primer.ru/catalog?utm_source=yandex&utm_medium=cpc&utm_campaign=search_msk
Поиск_Окна_Москва;ремонт окон реферат скачать;410;19;780,00;0;https://okna-primer.ru/catalog?utm_source=yandex&utm_medium=cpc&utm_campaign=search_msk
Поиск_Окна_Москва;остекление балкона под ключ цена;650;40;4200,00;2;https://okna-primer.ru/balcony?utm_source=yandex&utm_medium=cpc&utm_campaign=search_msk
Поиск_Окна_Москва;купить окна недорого;300;12;320,00;0;https://okna-primer.ru/sale?utm_source=yandex&utm_medium=cpc
РСЯ_Окна_Область;пластиковые окна купить москва;950;31;1400,00;1;https://okna-primer.ru/catalog?utm_source=yandex&utm_medium=cpc&utm_campaign=rsya_mo
РСЯ_Окна_Область;б у пластиковые окна авито даром;620;28;920,00;0;https://okna-primer.ru/catalog
РСЯ_Окна_Область;установка окон москва прайс;510;24;1100,00;2;https://okna-primer.ru/price?utm_source=yandex&utm_medium=cpc&utm_campaign=rsya_mo
Итого;;5480;291;14770,50;11;`,

    usn: `Дата;Тип операции;Сумма;С НДС;Входящий НДС;Содержание операции
2026-01-15;Доход;4 800 000,00;Нет;0,00;Оплата от покупателя ООО Альфа-Логистика
2026-01-22;Расход;2 640 000,00;Да;440 000,00;Закупка комплектующих у ООО Поставщик-1
2026-01-28;Расход;450 000,00;Нет;0,00;Аренда офиса и склада за январь
2026-02-14;Доход;5 100 000,00;Нет;0,00;Поступление по счетам оптовых клиентов
2026-02-20;Расход;2 880 000,00;Да;480 000,00;Закупка партии товара у ООО Поставщик-2
2026-02-26;Расход;470 000,00;Нет;0,00;Фонд оплаты труда за февраль
2026-03-16;Доход;5 400 000,00;Нет;0,00;Выручка по контрактам за март 2026
2026-03-21;Расход;3 120 000,00;Да;520 000,00;Закупка сырья и упаковки с НДС 20%
2026-03-27;Расход;480 000,00;Нет;0,00;Услуги доставки и аренда за март
2026-04-12;Доход;6 200 000,00;Нет;0,00;Оплата по контракту (превышение 20 млн)
2026-04-19;Расход;3 600 000,00;Да;600 000,00;Закупка оборудования с НДС
2026-04-28;Расход;500 000,00;Нет;0,00;Зарплата и аренда за апрель
2026-05-15;Доход;5 800 000,00;Нет;0,00;Реализация продукции за май 2026
2026-05-22;Расход;3 360 000,00;Да;560 000,00;Закупка материалов с НДС
2026-05-29;Расход;490 000,00;Нет;0,00;Административные расходы за май
2026-06-18;Доход;6 500 000,00;Нет;0,00;Оплата от покупателей за июнь 2026
2026-06-24;Расход;3 900 000,00;Да;650 000,00;Поставка комплектующих с НДС
2026-06-29;Расход;510 000,00;Нет;0,00;Зарплата, аренда и связь за июнь`,

    avito: `<?xml version="1.0" encoding="utf-8"?>
<Ads formatVersion="3" target="Avito.ru">
  <Ad>
    <Id>AV-1001</Id>
    <Category>Мебель и интерьер</Category>
    <Title>Диван угловой тканевый серый</Title>
    <Description>Новый угловой диван с механизмом дельфин и ящиком для белья. Доставка по городу в день заказа.</Description>
    <Price>34900</Price>
    <Address>Москва, ул. Примерная, 10</Address>
    <Images>
      <Image url="https://cdn.example.ru/avito/sofa-1001-a.jpg"/>
      <Image url="https://cdn.example.ru/avito/sofa-1001-b.jpg"/>
    </Images>
  </Ad>
  <Ad>
    <Id>AV-1002</Id>
    <Category>Мебель и интерьер</Category>
    <Title>Очень длинный заголовок дивана трансформера еврокнижка со спальным местом в Москве недорого</Title>
    <Description>Отличный диван от фабрики. Звоните напрямую +7 (999) 123-45-67 или смотрите каталог https://mebel-primer.ru/catalog</Description>
    <Price>28500</Price>
    <Address>Москва, ул. Примерная, 12</Address>
    <Images>
      <Image url="https://cdn.example.ru/avito/sofa-1002.jpg"/>
    </Images>
  </Ad>
  <Ad>
    <Id>AV-1001</Id>
    <Category>Мебель и интерьер</Category>
    <Title>Диван угловой тканевый серый</Title>
    <Description>Повторное объявление того же дивана с тем же адресом: риск блокировки за дубль.</Description>
    <Price>34900</Price>
    <Address>Москва, ул. Примерная, 10</Address>
    <Images>
      <Image url="https://cdn.example.ru/avito/sofa-1001-a.jpg"/>
    </Images>
  </Ad>
  <Ad>
    <Id>AV-1004</Id>
    <Category>Мебель и интерьер</Category>
    <Title>Кресло офисное эргономичное</Title>
    <Description>Удобное кресло. Канал в телеграм: t.me/mebel_primer_channel</Description>
    <Price>0</Price>
    <Address>Москва, ул. Примерная, 15</Address>
    <Images></Images>
  </Ad>
  <Ad>
    <Id>AV-1005</Id>
    <Category></Category>
    <Title>Стол письменный дуб сонома</Title>
    <Description></Description>
    <Price>8900</Price>
    <Address>Москва, ул. Примерная, 18</Address>
    <Images>
      <Image url="https://cdn.example.ru/avito/table-1005.jpg"/>
    </Images>
  </Ad>
</Ads>`,

    rekvizity: `Наименование;ИНН;КПП;ОГРН;БИК;Р/С;К/С
ООО «Альфа-Поставка»;7707123458;770701001;1027700123450;044525225;40702810700001234567;30101810400000000225
ИП Соколов А. В.;771512345691;;318774600123452;044525974;40802810500007654321;30101810900000000974
ООО «Север-Строй»;7810543216;781001001;1157847009870;044030653;40702810500009998877;30101810500000000653
ООО «Опечатка-ИНН»;7707123459;770701001;1027700123451;044525225;40702810800001234567;30101810400000000225
ООО «Дубль-Поставка»;7707123458;770701001;1027700123450;044525225;40702810700001234567;30101810400000000225
ООО «Кривой-БИК»;7810543216;78100100;1157847009870;994030653;40702810500009998877;30101810500000000653`,

    upd_bank: `Номер п/п;Дата операции;Контрагент;ИНН;Сумма;Назначение платежа
101;17.11.2026;ООО "Альфа Логистика";7701234567;15 400,50;Оплата по счету № СЧ-101 от 15.11.2026, в т.ч. НДС
102;20.11.2026;ИП Смирнов А.В.;770198765432;35 000,00;Оплата за услуги по УПД 201 и 202
103;12.11.2026;ООО "Бета Сервис";7802345678;40 000,00;Аванс по Акт № АКТ-301 от 10.11.2026
104;24.11.2026;ООО "Бета Сервис";7802345678;20 000,00;Окончательный расчет по Акт АКТ-301
105;25.11.2026;ООО "Гамма Трейд";6603456789;30 000,00;Частичная оплата по сч. СЧ-401 от 20.11.2026
106;24.11.2026;ООО "Эпсилон ИТ";7705678901;-12 300,00;Оплата поставщику по УПД № УПД-601 от 23.11.2026
107;26.11.2026;ООО "Омега Консалт";7706789012;9 500,00;Поступление по договору б/н без закрывающего документа`,

    upd_docs: `Номер документа;Дата документа;Тип документа;Контрагент;ИНН;Сумма с НДС;Направление
СЧ-101;15.11.2026;Счёт;ООО "Альфа Логистика";7701234567;15 400,50;Приход
УПД-201;16.11.2026;УПД;ИП Смирнов А.В.;770198765432;10 000,00;Приход
УПД-202;18.11.2026;УПД;ИП Смирнов А.В.;770198765432;25 000,00;Приход
АКТ-301;10.11.2026;Акт;ООО "Бета Сервис";7802345678;60 000,00;Приход
СЧ-401;20.11.2026;Счёт;ООО "Гамма Трейд";6603456789;50 000,00;Приход
УПД-501;22.11.2026;УПД;ООО "Дельта Снаб";5404567890;18 750,00;Приход
УПД-601;23.11.2026;УПД;ООО "Эпсилон ИТ";7705678901;12 300,00;Расход`,
  };

  // =========================================================================
  // 9. BROWSER UI CONTROLLER (runs only when `document` is present)
  // =========================================================================

  function escHtml(s) {
    return String(s === null || s === undefined ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function downloadCsv(filename, headers, rows) {
    const lines = [headers.map((h) => `"${String(h).replace(/"/g, '""')}"`).join(';')];
    for (const r of rows) {
      lines.push(r.map((c) => `"${String(c === null || c === undefined ? '' : c).replace(/"/g, '""')}"`).join(';'));
    }
    const blob = new Blob(['\uFEFF' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  async function readFileAsUint8(file) {
    const ab = await file.arrayBuffer();
    return new Uint8Array(ab);
  }

  function initBrowserUi() {
    if (typeof document === 'undefined') return;
    const state = {
      activeTool: 'wb',
      lastExport: null,
      files: {},
    };

    const tabs = Array.from(document.querySelectorAll('[data-tool-tab]'));
    const panels = Array.from(document.querySelectorAll('[data-tool-panel]'));
    const resultEl = document.getElementById('calc-result');
    const exportBtn = document.getElementById('btn-export-csv');
    const errorEl = document.getElementById('calc-error');

    function showError(msg) {
      if (!errorEl) return;
      errorEl.textContent = msg;
      errorEl.hidden = !msg;
    }

    function setExport(filename, headers, rows) {
      state.lastExport = { filename, headers, rows };
      if (exportBtn) exportBtn.hidden = false;
    }

    if (exportBtn) {
      exportBtn.addEventListener('click', () => {
        if (state.lastExport) {
          downloadCsv(state.lastExport.filename, state.lastExport.headers, state.lastExport.rows);
        }
      });
    }

    function activateTool(tool, autoDemo) {
      const valid = ['wb', 'direct', 'usn', 'avito', 'rekvizity', 'upd'];
      const target = valid.includes(tool) ? tool : 'wb';
      state.activeTool = target;
      tabs.forEach((t) => {
        const isActive = t.getAttribute('data-tool-tab') === target;
        t.classList.toggle('active', isActive);
        t.setAttribute('aria-selected', isActive ? 'true' : 'false');
      });
      panels.forEach((p) => {
        p.hidden = p.getAttribute('data-tool-panel') !== target;
      });
      showError('');
      try {
        const url = new URL(window.location.href);
        url.searchParams.set('tool', target);
        window.history.replaceState({}, '', url.toString());
      } catch (_) {}
      if (autoDemo) runDemo(target);
    }

    tabs.forEach((t) => {
      t.addEventListener('click', () => activateTool(t.getAttribute('data-tool-tab'), false));
    });

    // Renderers
    function renderWb(res) {
      const s = res.summary;
      const warnHtml = s.missingCogsCount
        ? `<div class="alert alert-warn">Внимание: не указана закупочная цена для ${s.missingCogsCount} артикулов. Подтвержденная прибыль по заполненным позициям: <b>${fmtMoney(s.confirmedProfit)} руб.</b></div>`
        : '';
      const rowsHtml = res.items
        .map((it) => {
          const badgeCls =
            it.status === 'loss_making'
              ? 'badge-red'
              : it.status === 'ok'
              ? 'badge-green'
              : 'badge-amber';
          return `<tr>
            <td>${escHtml(it.mp)}</td>
            <td class="mono">${escHtml(it.sku)}</td>
            <td>${escHtml(it.name)}</td>
            <td><span class="badge ${badgeCls}">${escHtml(it.statusLabel)}</span></td>
            <td class="num">${it.netQty} (${fmtPct(it.buybackPct)})</td>
            <td class="num">${fmtMoney(it.netRevenue)}</td>
            <td class="num">${fmtMoney(it.mpFees)}</td>
            <td class="num">${fmtMoney(it.cogsTotal)}</td>
            <td class="num">${fmtMoney(it.tax)}</td>
            <td class="num ${it.netProfit < 0 ? 'text-red' : 'text-green'}"><b>${fmtMoney(it.netProfit)}</b></td>
            <td class="num">${fmtPct(it.marginPct)}</td>
          </tr>`;
        })
        .join('');

      resultEl.innerHTML = `
        <div class="kpi-grid">
          <div class="kpi-card"><div class="kpi-label">Чистая выручка</div><div class="kpi-val">${fmtMoney(s.totalNetRevenue)} ₽</div></div>
          <div class="kpi-card"><div class="kpi-label">Удержания МП + реклама</div><div class="kpi-val">${fmtMoney(s.totalMpFees)} ₽</div></div>
          <div class="kpi-card"><div class="kpi-label">Закупка и налог</div><div class="kpi-val">${fmtMoney(s.totalCogs + s.totalTax)} ₽</div></div>
          <div class="kpi-card"><div class="kpi-label">Итоговая прибыль</div><div class="kpi-val ${s.totalProfit < 0 ? 'text-red' : 'text-green'}">${fmtMoney(s.totalProfit)} ₽ (${fmtPct(s.marginPct)})</div></div>
        </div>
        ${warnHtml}
        <div class="table-wrap"><table>
          <thead><tr><th>МП</th><th>Артикул</th><th>Товар</th><th>Статус</th><th class="num">Выкуп</th><th class="num">Выручка</th><th class="num">Расходы МП</th><th class="num">Закупка</th><th class="num">Налог</th><th class="num">Прибыль</th><th class="num">Маржа</th></tr></thead>
          <tbody>${rowsHtml}</tbody>
        </table></div>`;

      setExport(
        'wb_ozon_unit_profit.csv',
        ['МП', 'Артикул', 'Товар', 'Статус', 'Выкуп шт', 'Выкуп %', 'Выручка', 'Удержания МП', 'Закупка', 'Налог', 'Прибыль', 'Маржа %'],
        res.items.map((it) => [it.mp, it.sku, it.name, it.statusLabel, it.netQty, it.buybackPct, it.netRevenue, it.mpFees, it.cogsTotal, it.tax, it.netProfit, it.marginPct])
      );
    }

    function renderDirect(res) {
      const s = res.summary;
      const wasteHtml = res.wasteRows
        .map(
          (r) => `<tr><td>${escHtml(r.campaign)}</td><td>${escHtml(r.query)}</td><td class="num">${r.clicks}</td><td class="num text-red"><b>${fmtMoney(r.cost)}</b></td><td class="num">${fmtMoney(r.cpc)}</td></tr>`
        )
        .join('');
      const negText = res.safeNegatives.map((w) => `-${w}`).join(' ');

      resultEl.innerHTML = `
        <div class="kpi-grid">
          <div class="kpi-card"><div class="kpi-label">Общий расход</div><div class="kpi-val">${fmtMoney(s.totalCost)} ₽</div></div>
          <div class="kpi-card"><div class="kpi-label">Слив без конверсий</div><div class="kpi-val text-red">${fmtMoney(s.wasteCost)} ₽ (${fmtPct(s.wastePct)})</div></div>
          <div class="kpi-card"><div class="kpi-label">Средний CPA</div><div class="kpi-val">${fmtMoney(s.avgCpa)} ₽</div></div>
          <div class="kpi-card"><div class="kpi-label">Проблем: CPA / Дубли / UTM</div><div class="kpi-val">${s.highCpaCount} / ${s.crossDupCount} / ${s.utmErrorCount}</div></div>
        </div>
        ${
          negText
            ? `<div class="code-box"><div class="code-title">Безопасные минус-слова (не пересекаются с конверсионными запросами):</div><pre class="mono">${escHtml(negText)}</pre></div>`
            : ''
        }
        <h3 class="sub-h">Запросы со сливом бюджета (0 конверсий)</h3>
        <div class="table-wrap"><table>
          <thead><tr><th>Кампания</th><th>Поисковый запрос</th><th class="num">Клики</th><th class="num">Расход, ₽</th><th class="num">CPC, ₽</th></tr></thead>
          <tbody>${wasteHtml || '<tr><td colspan="5">Слив выше порога не обнаружен.</td></tr>'}</tbody>
        </table></div>
        <div class="alert alert-ok">Нужна сверка расходов Директа с отказными лидами в Битрикс24 и клиппер без платных API? <a href="https://keng147.github.io/b24-crm-helper/" target="_blank" rel="noopener"><b>Открыть b24-crm-helper</b></a></div>`;

      setExport(
        'direct_waste_audit.csv',
        ['Кампания', 'Запрос', 'Клики', 'Расход', 'CPC'],
        res.wasteRows.map((r) => [r.campaign, r.query, r.clicks, r.cost, r.cpc])
      );
    }

    function renderUsn(res) {
      const s = res.summary;
      const best = s.recommended;
      const rowsHtml = res.regimes
        .map((r) => {
          const isBest = best && r.id === best.id;
          return `<tr class="${isBest ? 'row-highlight' : ''}">
            <td>${escHtml(r.usnLabel)}</td>
            <td>${escHtml(r.vatLabel)}</td>
            <td>${r.available ? '<span class="badge badge-green">Доступен</span>' : `<span class="badge badge-red">Недоступен</span>`}</td>
            <td class="num">${fmtMoney(r.usnTax)}</td>
            <td class="num">${fmtMoney(r.vatTax)}</td>
            <td class="num"><b>${fmtMoney(r.totalTax)}</b></td>
            <td class="num">${fmtPct(r.effRate)}</td>
          </tr>`;
        })
        .join('');

      resultEl.innerHTML = `
        <div class="kpi-grid">
          <div class="kpi-card"><div class="kpi-label">Доходы / Расходы</div><div class="kpi-val">${fmtMoney(s.totalIncome)} ₽</div></div>
          <div class="kpi-card"><div class="kpi-label">Порог 20 млн (НДС)</div><div class="kpi-val ${s.crossed20mMonth ? 'text-amber' : 'text-green'}">${s.crossed20mMonth ? `Превышен в ${s.crossed20mMonth}` : 'Не превышен'}</div></div>
          <div class="kpi-card"><div class="kpi-label">Лучший режим</div><div class="kpi-val text-green">${best ? `${fmtMoney(best.totalTax)} ₽` : '-'}</div></div>
          <div class="kpi-card"><div class="kpi-label">Экономия до</div><div class="kpi-val text-green">${fmtMoney(s.maxSavings)} ₽</div></div>
        </div>
        ${
          best
            ? `<div class="alert alert-ok">Рекомендация: <b>${escHtml(best.usnLabel)} + ${escHtml(best.vatLabel)}</b>. Итого налогов: <b>${fmtMoney(best.totalTax)} ₽</b> (эффективная ставка ${fmtPct(best.effRate)}).</div>`
            : ''
        }
        <div class="alert alert-ok">Дедлайн перехода на АУСН - 31 декабря 2026 года: <a href="https://keng147.github.io/usn-ausn-2027/" target="_blank" rel="noopener"><b>открыть полный комплект (Excel с 218 формулами + 5 шаблонов DOCX для ФНС и контрагентов)</b></a></div>
        <div class="table-wrap"><table>
          <thead><tr><th>Режим УСН / АУСН</th><th>Режим НДС</th><th>Статус</th><th class="num">Налог, ₽</th><th class="num">НДС, ₽</th><th class="num">Итого, ₽</th><th class="num">Ставка</th></tr></thead>
          <tbody>${rowsHtml}</tbody>
        </table></div>`;

      setExport(
        'usn_nds_2026_comparison.csv',
        ['Режим УСН', 'Режим НДС', 'Доступен', 'УСН', 'НДС', 'Итого налоги', 'Эффективная ставка %'],
        res.regimes.map((r) => [r.usnLabel, r.vatLabel, r.available ? 'Да' : 'Нет', r.usnTax, r.vatTax, r.totalTax, r.effRate])
      );
    }

    function renderAvito(res) {
      const s = res.summary;
      const rowsHtml = res.results
        .map((ad) => {
          const iss = ad.issues.length
            ? ad.issues.map((i) => `<div class="err-line">${escHtml(i.msg)}</div>`).join('')
            : '<span class="badge badge-green">Без ошибок</span>';
          return `<tr>
            <td class="mono">${escHtml(ad.id)}</td>
            <td>${escHtml(ad.title)}</td>
            <td class="num">${fmtMoney(ad.price)}</td>
            <td class="num">${ad.images}</td>
            <td>${iss}</td>
          </tr>`;
        })
        .join('');

      resultEl.innerHTML = `
        <div class="kpi-grid">
          <div class="kpi-card"><div class="kpi-label">Всего объявлений</div><div class="kpi-val">${s.totalAds}</div></div>
          <div class="kpi-card"><div class="kpi-label">Валидных</div><div class="kpi-val text-green">${s.validCount}</div></div>
          <div class="kpi-card"><div class="kpi-label">С ошибками</div><div class="kpi-val text-red">${s.errorAdsCount}</div></div>
          <div class="kpi-card"><div class="kpi-label">Всего нарушений</div><div class="kpi-val text-amber">${s.totalViolations}</div></div>
        </div>
        <div class="table-wrap"><table>
          <thead><tr><th>Id</th><th>Заголовок</th><th class="num">Цена</th><th class="num">Фото</th><th>Найденные проблемы</th></tr></thead>
          <tbody>${rowsHtml}</tbody>
        </table></div>
        <div class="alert alert-ok">Переносите обращения из чатов Авито и резюме hh.ru в Битрикс24 без платных API: <a href="https://keng147.github.io/b24-crm-helper/" target="_blank" rel="noopener"><b>открыть b24-crm-helper</b></a></div>`;

      setExport(
        'avito_feed_audit.csv',
        ['Id', 'Заголовок', 'Цена', 'Фото', 'Нарушения'],
        res.results.map((ad) => [ad.id, ad.title, ad.price, ad.images, ad.issues.map((i) => i.msg).join(' | ')])
      );
    }

    function renderRekvizity(res) {
      const s = res.summary;
      const rowsHtml = res.results
        .map((r) => {
          const st = r.errors.length
            ? r.errorLabels.map((e) => `<div class="err-line">${escHtml(e)}</div>`).join('')
            : '<span class="badge badge-green">Реквизиты корректны</span>';
          return `<tr>
            <td>${r.row}</td>
            <td>${escHtml(r.name)}</td>
            <td class="mono">${escHtml(r.inn)}</td>
            <td class="mono">${escHtml(r.bik)}</td>
            <td>${st}</td>
          </tr>`;
        })
        .join('');

      resultEl.innerHTML = `
        <div class="kpi-grid">
          <div class="kpi-card"><div class="kpi-label">Проверено контрагентов</div><div class="kpi-val">${s.total}</div></div>
          <div class="kpi-card"><div class="kpi-label">Без ошибок</div><div class="kpi-val text-green">${s.okCount}</div></div>
          <div class="kpi-card"><div class="kpi-label">С ошибками</div><div class="kpi-val text-red">${s.errCount}</div></div>
          <div class="kpi-card"><div class="kpi-label">Дубли ИНН / Р/С</div><div class="kpi-val text-amber">${s.dupInnCount} / ${s.dupRsCount}</div></div>
        </div>
        <div class="table-wrap"><table>
          <thead><tr><th>Строка</th><th>Контрагент</th><th>ИНН</th><th>БИК</th><th>Результат проверки</th></tr></thead>
          <tbody>${rowsHtml}</tbody>
        </table></div>
        <div class="alert alert-ok">Работаете со сканами УПД, счетов и договоров? Локальные браузерные расширения PDF и OCR по 152-ФЗ (без облака): <a href="https://keng147.github.io/office-extensions/" target="_blank" rel="noopener"><b>открыть витрину расширений</b></a></div>`;

      setExport(
        'rekvizity_audit.csv',
        ['Строка', 'Контрагент', 'ИНН', 'БИК', 'Р/С', 'Ошибки'],
        res.results.map((r) => [r.row, r.name, r.inn, r.bik, r.rs, r.errorLabels.join(' | ')])
      );
    }

    function renderUpd(res) {
      const s = res.summary;
      const gRows = res.matchedGroups
        .map(
          (g) => `<tr><td><span class="badge badge-green">${escHtml(g.matchType)}</span></td><td>${escHtml(g.counterparty)}</td><td class="mono">${escHtml(g.docs.join(', '))}</td><td class="mono">${escHtml(g.payments.join(', '))}</td><td class="num"><b>${fmtMoney(g.paySum)}</b></td></tr>`
        )
        .join('');
      const pRows = res.partialItems
        .map(
          (p) => `<tr><td><span class="badge badge-amber">${escHtml(p.status)}</span></td><td>${escHtml(p.counterparty)}</td><td class="mono">${escHtml(p.docNum)}</td><td class="num">${fmtMoney(p.docSum)}</td><td class="num">${fmtMoney(p.paySum)}</td><td class="num text-red">${fmtMoney(p.diff)}</td></tr>`
        )
        .join('');
      const uRows = res.unpaidDocs
        .map(
          (d) => `<tr><td><span class="badge badge-red">Не оплачен</span></td><td>${escHtml(d.counterparty)}</td><td class="mono">${escHtml(d.docNum)}</td><td class="num">${fmtMoney(d.amount)}</td></tr>`
        )
        .join('');
      const unkRows = res.unidentifiedPayments
        .map(
          (p) => `<tr><td><span class="badge badge-red">Без документа</span></td><td>${escHtml(p.counterparty)}</td><td class="mono">П/П ${escHtml(p.ppNum)}</td><td class="num">${fmtMoney(p.amount)}</td><td>${escHtml(p.purpose)}</td></tr>`
        )
        .join('');

      resultEl.innerHTML = `
        <div class="kpi-grid">
          <div class="kpi-card"><div class="kpi-label">Сведено полностью</div><div class="kpi-val text-green">${fmtMoney(s.reconciledSum)} ₽ (${s.matchedGroupsCount} гр.)</div></div>
          <div class="kpi-card"><div class="kpi-label">Частичная оплата</div><div class="kpi-val text-amber">${s.partialCount} док.</div></div>
          <div class="kpi-card"><div class="kpi-label">Не закрыто документов</div><div class="kpi-val text-red">${fmtMoney(s.unpaidSum)} ₽ (${s.unpaidCount})</div></div>
          <div class="kpi-card"><div class="kpi-label">Платежи без УПД</div><div class="kpi-val text-red">${fmtMoney(s.unidentifiedSum)} ₽ (${s.unidentifiedCount})</div></div>
        </div>
        <h3 class="sub-h">Успешно сведенные группы</h3>
        <div class="table-wrap"><table>
          <thead><tr><th>Тип сверки</th><th>Контрагент</th><th>Документы</th><th>Платежи</th><th class="num">Сумма, ₽</th></tr></thead>
          <tbody>${gRows || '<tr><td colspan="5">Нет полных совпадений.</td></tr>'}</tbody>
        </table></div>
        ${
          pRows
            ? `<h3 class="sub-h">Частичная оплата и переплаты</h3><div class="table-wrap"><table><thead><tr><th>Статус</th><th>Контрагент</th><th>Документ</th><th class="num">Документ, ₽</th><th class="num">Оплачено, ₽</th><th class="num">Разница, ₽</th></tr></thead><tbody>${pRows}</tbody></table></div>`
            : ''
        }
        ${
          uRows
            ? `<h3 class="sub-h">Неоплаченные документы</h3><div class="table-wrap"><table><thead><tr><th>Статус</th><th>Контрагент</th><th>Документ</th><th class="num">Сумма, ₽</th></tr></thead><tbody>${uRows}</tbody></table></div>`
            : ''
        }
        ${
          unkRows
            ? `<h3 class="sub-h">Неидентифицированные платежи в выписке</h3><div class="table-wrap"><table><thead><tr><th>Статус</th><th>Контрагент</th><th>П/П</th><th class="num">Сумма, ₽</th><th>Назначение</th></tr></thead><tbody>${unkRows}</tbody></table></div>`
            : ''
        }
        <div class="alert alert-ok">Сжатие PDF и распознавание сканов УПД/счетов в Word, Excel и 1С локально по 152-ФЗ: <a href="https://keng147.github.io/office-extensions/" target="_blank" rel="noopener"><b>открыть витрину расширений</b></a></div>`;

      setExport(
        'upd_bank_reconciliation.csv',
        ['Тип', 'Контрагент', 'Документы', 'Платежи', 'Сумма'],
        [
          ...res.matchedGroups.map((g) => [g.matchType, g.counterparty, g.docs.join(', '), g.payments.join(', '), g.paySum]),
          ...res.partialItems.map((p) => [p.status, p.counterparty, p.docNum, p.payments.join(', '), p.paySum]),
          ...res.unpaidDocs.map((d) => ['Не оплачен', d.counterparty, d.docNum, '', d.amount]),
          ...res.unidentifiedPayments.map((p) => ['Без документа', p.counterparty, '', p.ppNum, p.amount]),
        ]
      );
    }

    function runDemo(tool) {
      showError('');
      try {
        if (tool === 'wb') {
          const rep = parseCsvRows(DEMOS.wb_report).rows;
          const cg = parseCsvRows(DEMOS.wb_cogs).rows;
          const taxMode = document.getElementById('wb-tax-mode').value;
          const taxRate = Number(document.getElementById('wb-tax-rate').value || 6);
          renderWb(analyzeWbOzon(rep, cg, { taxMode, taxRate }));
        } else if (tool === 'direct') {
          const rows = parseCsvRows(DEMOS.direct).rows;
          const wasteThreshold = Number(document.getElementById('dir-waste-min').value || 500);
          const targetCpa = Number(document.getElementById('dir-target-cpa').value || 1500);
          renderDirect(analyzeDirect(rows, { wasteThreshold, targetCpa }));
        } else if (tool === 'usn') {
          const rows = parseCsvRows(DEMOS.usn).rows;
          const baseVatRate = Number(document.getElementById('usn-vat-rate').value || 22);
          renderUsn(analyzeUsn2026(rows, { baseVatRate }));
        } else if (tool === 'avito') {
          renderAvito(analyzeAvitoXml(DEMOS.avito));
        } else if (tool === 'rekvizity') {
          renderRekvizity(analyzeRekvizity(parseCsvRows(DEMOS.rekvizity).rows));
        } else if (tool === 'upd') {
          renderUpd(analyzeUpdBank(parseCsvRows(DEMOS.upd_docs).rows, parseCsvRows(DEMOS.upd_bank).rows));
        }
      } catch (err) {
        showError(`Ошибка расчета: ${err.message}`);
      }
    }

    // Bind demo buttons
    document.querySelectorAll('[data-run-demo]').forEach((btn) => {
      btn.addEventListener('click', () => runDemo(btn.getAttribute('data-run-demo')));
    });

    // Bind calculation buttons for user files
    const bindBtn = (id, fn) => {
      const el = document.getElementById(id);
      if (el) el.addEventListener('click', () => fn().catch((e) => showError(`Ошибка: ${e.message}`)));
    };

    bindBtn('btn-run-wb', async () => {
      showError('');
      const fRep = document.getElementById('wb-file-report').files[0];
      if (!fRep) return runDemo('wb');
      const repParsed = await parseTableInput(await readFileAsUint8(fRep), fRep.name);
      const fCogs = document.getElementById('wb-file-cogs').files[0];
      const cogsParsed = fCogs ? await parseTableInput(await readFileAsUint8(fCogs), fCogs.name) : { rows: [] };
      const taxMode = document.getElementById('wb-tax-mode').value;
      const taxRate = Number(document.getElementById('wb-tax-rate').value || 6);
      renderWb(analyzeWbOzon(repParsed.rows, cogsParsed.rows, { taxMode, taxRate }));
    });

    bindBtn('btn-run-direct', async () => {
      showError('');
      const f = document.getElementById('dir-file').files[0];
      if (!f) return runDemo('direct');
      const parsed = await parseTableInput(await readFileAsUint8(f), f.name);
      const wasteThreshold = Number(document.getElementById('dir-waste-min').value || 500);
      const targetCpa = Number(document.getElementById('dir-target-cpa').value || 1500);
      renderDirect(analyzeDirect(parsed.rows, { wasteThreshold, targetCpa }));
    });

    bindBtn('btn-run-usn', async () => {
      showError('');
      const f = document.getElementById('usn-file').files[0];
      if (!f) return runDemo('usn');
      const parsed = await parseTableInput(await readFileAsUint8(f), f.name);
      const baseVatRate = Number(document.getElementById('usn-vat-rate').value || 22);
      renderUsn(analyzeUsn2026(parsed.rows, { baseVatRate }));
    });

    bindBtn('btn-run-avito', async () => {
      showError('');
      const f = document.getElementById('avito-file').files[0];
      if (!f) return runDemo('avito');
      const text = decodeTextBuffer(await readFileAsUint8(f));
      renderAvito(analyzeAvitoXml(text));
    });

    bindBtn('btn-run-rekvizity', async () => {
      showError('');
      const f = document.getElementById('rekv-file').files[0];
      if (!f) return runDemo('rekvizity');
      const parsed = await parseTableInput(await readFileAsUint8(f), f.name);
      renderRekvizity(analyzeRekvizity(parsed.rows));
    });

    bindBtn('btn-run-upd', async () => {
      showError('');
      const fDocs = document.getElementById('upd-file-docs').files[0];
      const fBank = document.getElementById('upd-file-bank').files[0];
      if (!fDocs || !fBank) return runDemo('upd');
      const dParsed = await parseTableInput(await readFileAsUint8(fDocs), fDocs.name);
      const bParsed = await parseTableInput(await readFileAsUint8(fBank), fBank.name);
      renderUpd(analyzeUpdBank(dParsed.rows, bParsed.rows));
    });

    // Initial deep-link routing (?tool=wb|direct|usn|avito|rekvizity|upd)
    const params = new URLSearchParams(window.location.search);
    const startTool = params.get('tool') || 'wb';
    activateTool(startTool, true);
  }

  if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', initBrowserUi);
    } else {
      initBrowserUi();
    }
  }

  const api = {
    decodeTextBuffer,
    parseCsvRows,
    parseXlsxRows,
    parseTableInput,
    analyzeWbOzon,
    analyzeDirect,
    analyzeUsn2026,
    analyzeAvitoXml,
    analyzeRekvizity,
    analyzeUpdBank,
    DEMOS,
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else {
    root.AgentSkillsCalc = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : window);
