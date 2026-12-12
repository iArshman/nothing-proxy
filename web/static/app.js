var cachedApps = [];
var cachedNodes = [];
var cachedSubs = [];
var currentStatusData = null;
var lastActiveNodeId = "";
var lastNodesSig = "";
var lastSubsSig = "";
var subInitialized = false;
var dnsInitialized = false;
var transportInitialized = false;
var transportDirty = false;
var portsInitialized = false;
var portsDirty = false;
var probeInitialized = false;
var probeDirty = false;
var currentEditTab = "visual";
var editingBaseOutbound = null;

var nodeFilterGroup = "fastest";
var selectedCountryCode = "";
var nodeSortBy = "latency";
var openNodeMenuId = "";
var bulkMode = false;
var bulkSelectedMap = {};
var confirmDeleteState = null;

var pickerDraftMap = {};
var pickerFilterKind = "all";
var appPickerTarget = "split";
var appModeOverride = "";
var lastSplitMode = "bypass";
var currentProxyMode = "rule";
var currentIPv6Mode = "disable";
var currentProxyStack = "tproxy";
var currentTunAvailable = false;
var currentAutoPingEnabled = true;
var currentAutoPingMinutes = 5;
var activePickerSheet = "";
var errorSheetNodeId = "";
var forceProxyUIDMap = {};
var appLeakGuardEnabled = false;

window.nothingProxyProbing = false;
window.nothingProxyProbeState = "untested";
window.nothingProxyUptimeSec = 0;
window.nothingProxyUptimeSyncMs = Date.now();
window.canStartProxyNow = function () {
  return currentProxyMode === "direct" || (cachedNodes && cachedNodes.length > 0);
};

function req(method, url, body, cb) {
  var xhr = new XMLHttpRequest();
  xhr.open(method, url, true);
  if (body) { xhr.setRequestHeader("Content-Type", "application/json"); }
  xhr.onreadystatechange = function () {
    if (xhr.readyState === 4) { cb(xhr.status, xhr.responseText); }
  };
  xhr.send(body ? JSON.stringify(body) : null);
}

function showMsg(txt) {
  var el = document.getElementById("toast");
  if (!el) return;
  el.innerHTML = txt;
  setTimeout(function () { if (el.innerHTML === txt) { el.innerHTML = ""; } }, 4500);
}

function esc(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function escAttr(s) {
  return String(s).replace(/\\/g, "\\\\").replace(/'/g, "\\'").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function formatTotalBytes(bytes) {
  var b = Number(bytes) || 0;
  if (b <= 0) return "0 B";
  var units = ["B", "KB", "MB", "GB", "TB"];
  var i = 0;
  while (b >= 1024 && i < units.length - 1) {
    b = b / 1024;
    i++;
  }
  return (b >= 10 || i === 0 ? b.toFixed(0) : b.toFixed(1)) + " " + units[i];
}

function copyTextValue(text, okMsg) {
  if (!text) return;
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(function () {
      if (okMsg) showMsg(okMsg);
    }, function () {
      fallbackCopyText(text, okMsg);
    });
    return;
  }
  fallbackCopyText(text, okMsg);
}

function fallbackCopyText(text, okMsg) {
  var ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "readonly");
  ta.style.position = "fixed";
  ta.style.left = "-9999px";
  document.body.appendChild(ta);
  ta.select();
  try {
    document.execCommand("copy");
    if (okMsg) showMsg(okMsg);
  } catch (e) { }
  document.body.removeChild(ta);
}

function closeHeaderPopovers() {
  var addP = document.getElementById("nodeAddPopover");
  var moreP = document.getElementById("nodeMorePopover");
  if (addP) addP.className = "n-popover hidden";
  if (moreP) moreP.className = "n-popover n-popover-wide hidden";
  if (openNodeMenuId) {
    openNodeMenuId = "";
    lastNodesSig = "";
    renderNodes(cachedNodes, lastActiveNodeId);
  }
}

document.addEventListener("click", function () {
  var hadOpen = false;
  var addP = document.getElementById("nodeAddPopover");
  var moreP = document.getElementById("nodeMorePopover");
  if (addP && addP.className.indexOf("hidden") === -1) hadOpen = true;
  if (moreP && moreP.className.indexOf("hidden") === -1) hadOpen = true;
  if (openNodeMenuId) hadOpen = true;
  if (hadOpen) closeHeaderPopovers();
});

function toggleHeaderPopover(popoverId, ev) {
  if (ev && ev.stopPropagation) ev.stopPropagation();
  var target = document.getElementById(popoverId);
  if (!target) return;
  var isHidden = target.className.indexOf("hidden") !== -1;
  closeHeaderPopovers();
  if (isHidden) {
    target.className = (popoverId === "nodeMorePopover") ? "n-popover n-popover-wide" : "n-popover";
  }
}

function toggleNodeSearch() {
  closeHeaderPopovers();
  var wrap = document.getElementById("nodeSearchWrap");
  var btn = document.getElementById("btnNodeSearch");
  var inp = document.getElementById("nodeSearch");
  if (!wrap) return;
  var isHidden = wrap.className.indexOf("hidden") !== -1;
  if (isHidden) {
    wrap.className = "app-search-wrap";
    if (btn) btn.className = "hdr-ico-btn active";
    if (inp) inp.focus();
  } else {
    wrap.className = "app-search-wrap hidden";
    if (btn) btn.className = "hdr-ico-btn";
    if (inp && inp.value) {
      inp.value = "";
      onNodeSearchInput();
    }
  }
}

function onNodeSearchInput() {
  var inp = document.getElementById("nodeSearch");
  var clr = document.getElementById("nodeSearchClear");
  if (clr) clr.className = (inp && inp.value) ? "search-clear" : "search-clear hidden";
  renderNodes(cachedNodes, lastActiveNodeId);
}

function clearNodeSearch() {
  var inp = document.getElementById("nodeSearch");
  if (inp) inp.value = "";
  onNodeSearchInput();
}

function openNodeSubPanel(panelId) {
  closeHeaderPopovers();
  var subsP = document.getElementById("subsPanel");
  var impP = document.getElementById("importPanel");
  if (subsP) {
    var openSubs = (panelId === "subsPanel") && (subsP.className.indexOf("hidden") !== -1);
    subsP.className = openSubs ? "m3-surface ns-drawer-panel" : "m3-surface ns-drawer-panel hidden";
  }
  if (impP) {
    var openImp = (panelId === "importPanel") && (impP.className.indexOf("hidden") !== -1);
    impP.className = openImp ? "m3-surface ns-drawer-panel" : "m3-surface ns-drawer-panel hidden";
  }
}

function closeNodePanels() {
  var subsP = document.getElementById("subsPanel");
  var impP = document.getElementById("importPanel");
  if (subsP) subsP.className = "m3-surface ns-drawer-panel hidden";
  if (impP) impP.className = "m3-surface ns-drawer-panel hidden";
}

function showTab(name) {
  closeHeaderPopovers();
  closePickerSheet();
  closePingSheet();
  closeConfirmDeleteNodes();
  closeNodeErrorSheet();
  document.body.setAttribute("data-tab", name);

  var panelMap = {
    "sys": "p-status",
    "nodes": "p-nodes",
    "apps": "p-apps",
    "settings": "p-settings",
    "dns": "p-dns",
    "geo": "p-geo",
    "config": "p-config",
    "logs": "p-logs",
    "transport": "p-transport",
    "ports": "p-ports",
    "subs": "p-subs",
    "clients": "p-clients"
  };
  var classMap = {
    "nodes": "native-page ns-servers-page",
    "apps": "native-page ns-split-page",
    "settings": "native-page ns-settings-page"
  };
  for (var key in panelMap) {
    if (!panelMap.hasOwnProperty(key)) continue;
    var pEl = document.getElementById(panelMap[key]);
    if (pEl) {
      var baseCls = classMap[key] || "native-page ns-subpage";
      pEl.className = (key === name) ? baseCls : (baseCls + " hidden");
    }
  }

  var isSettings = (
    name === "settings" || name === "dns" || name === "geo" || name === "sys" ||
    name === "config" || name === "logs" || name === "transport" || name === "ports" ||
    name === "subs" || name === "clients"
  );
  var navActive = {
    "t-status": (name === "status"),
    "t-nodes": (name === "nodes"),
    "t-split": (name === "apps"),
    "t-settings": isSettings
  };
  for (var navId in navActive) {
    if (!navActive.hasOwnProperty(navId)) continue;
    var nEl = document.getElementById(navId);
    if (nEl) nEl.className = navActive[navId] ? "tab active" : "tab";
  }

  window.scrollTo(0, 0);
  if (name === "status" || name === "sys" || name === "transport" || name === "ports" || name === "subs") {
    refreshStatus();
  }
  if (name === "sys") { loadUsage(); }
  if (name === "dns") { loadDNS(); }
  if (name === "geo") { loadGeo(); }
  if (name === "apps") { loadApps(); }
  if (name === "config") { loadConfig(); }
  if (name === "logs") { loadLogs(); }
  if (name === "clients") { loadClients(); }
  schedulePoll();
}

function setDNSField(id, val) {
  document.getElementById(id).value = val;
  syncDNSChips();
}

function syncDNSChips() {
  var pairs = [
    ["dnsRemoteInput", "dnsRemoteChips"],
    ["dnsDirectInput", "dnsDirectChips"]
  ];
  for (var p = 0; p < pairs.length; p++) {
    var inp = document.getElementById(pairs[p][0]);
    var row = document.getElementById(pairs[p][1]);
    if (!inp || !row) continue;
    var val = inp.value.trim();
    var btns = row.getElementsByTagName("button");
    for (var i = 0; i < btns.length; i++) {
      var dv = btns[i].getAttribute("data-val") || "";
      btns[i].className = (val === dv) ? "np-btn btn-sm btn-active" : "np-btn btn-sm";
    }
  }
}

function summarizeDnsHost(raw) {
  var s = String(raw || "").trim();
  if (!s) return "Auto";
  return s.replace(/^https?:\/\//, "").replace(/^tcp:\/\//, "").split("/")[0] || s;
}

function syncPrivateDnsBanner(privDns) {
  var box = document.getElementById("privateDnsWarn");
  var txt = document.getElementById("privateDnsWarnText");
  if (!box) return;
  if (privDns && privDns.conflict) {
    if (txt && privDns.message) txt.textContent = privDns.message;
    box.className = "alert-warn";
  } else {
    box.className = "alert-warn hidden";
  }
}

function syncNetShieldButtons(mode) {
  var m = String(mode || "off").toLowerCase();
  var offBtn = document.getElementById("netshieldOffBtn");
  var adsBtn = document.getElementById("netshieldAdsBtn");
  var famBtn = document.getElementById("netshieldFamilyBtn");
  if (offBtn) offBtn.className = (m !== "ads" && m !== "family") ? "active" : "";
  if (adsBtn) adsBtn.className = (m === "ads") ? "active" : "";
  if (famBtn) famBtn.className = (m === "family") ? "active" : "";
}

function applyDNSUI(d, privDns) {
  if (!d) return;
  document.getElementById("dnsRemoteInput").value = d.remote_dns || "tcp://1.1.1.1";
  document.getElementById("dnsDirectInput").value = d.direct_dns || "1.1.1.1";
  var fallbackQS = d.query_strategy || "UseIPv4";
  document.getElementById("dnsRemoteStrategySel").value = d.remote_query_strategy || fallbackQS;
  document.getElementById("dnsDirectStrategySel").value = d.direct_query_strategy || fallbackQS;
  document.getElementById("dnsRedirectChk").checked = (d.dns_redirect !== false);
  syncNetShieldButtons(d.netshield_mode || "off");
  if (privDns !== undefined) syncPrivateDnsBanner(privDns);
  syncDNSChips();
}

function applyNetShield(mode) {
  syncNetShieldButtons(mode);
  showMsg("Applying NetShield preset (" + String(mode || "off").toUpperCase() + ")...");
  req("POST", "/api/dns", { netshield_mode: mode }, function (code, text) {
    if (code === 200) {
      try {
        var res = JSON.parse(text);
        if (res.dns) applyDNSUI(res.dns, res.private_dns);
      } catch (e) { }
      showMsg("NetShield preset applied.");
      refreshStatus();
    } else {
      var err = {};
      try { err = JSON.parse(text); } catch (e) { }
      showMsg("NetShield error: " + (err.error || text));
    }
  });
}

function loadDNS() {
  req("GET", "/api/dns", null, function (code, text) {
    if (code !== 200) { return; }
    var d = JSON.parse(text);
    applyDNSUI(d, d.private_dns);
    dnsInitialized = true;
  });
}

function saveDNS() {
  var r = document.getElementById("dnsRemoteInput").value;
  var d = document.getElementById("dnsDirectInput").value;
  var rs = document.getElementById("dnsRemoteStrategySel").value;
  var ds = document.getElementById("dnsDirectStrategySel").value;
  var rd = document.getElementById("dnsRedirectChk").checked;
  var combined = (rs === ds) ? rs : "UseIP";
  showMsg("Applying DNS settings and reloading engine...");
  req("POST", "/api/dns", {
    remote_dns: r,
    direct_dns: d,
    query_strategy: combined,
    remote_query_strategy: rs,
    direct_query_strategy: ds,
    dns_redirect: rd
  }, function (code, text) {
    if (code === 200) {
      showMsg("DNS updated and proxy engine restarted.");
      refreshStatus();
    } else {
      var err = {};
      try { err = JSON.parse(text); } catch (e) { }
      showMsg("DNS error: " + (err.error || text));
    }
  });
}

var GEO_PRESETS = {
  chocolate4u: {
    label: "Chocolate4U/Iran-v2ray-rules",
    shortLabel: "Chocolate4U",
    geoip: "https://github.com/Chocolate4U/Iran-v2ray-rules/releases/latest/download/geoip.dat",
    geosite: "https://github.com/Chocolate4U/Iran-v2ray-rules/releases/latest/download/geosite.dat"
  },
  fdeghy: {
    label: "FDeghy/Iran-v2ray-rules",
    shortLabel: "FDeghy",
    geoip: "https://github.com/FDeghy/Iran-v2ray-rules/releases/latest/download/geoip.dat",
    geosite: "https://github.com/FDeghy/Iran-v2ray-rules/releases/latest/download/geosite.dat"
  },
  loyalsoldier: {
    label: "Loyalsoldier/v2ray-rules-dat",
    shortLabel: "Loyalsoldier",
    geoip: "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
    geosite: "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"
  }
};
var installedGeoSource = "";

function normalizeGeoPresetKey(preset) {
  var k = String(preset || "").toLowerCase().trim();
  if (k === "iran") return "chocolate4u";
  if (k === "v2fly") return "loyalsoldier";
  if (GEO_PRESETS[k]) return k;
  if (k === "custom") return "custom";
  return "";
}

function geoSourceLabel(key) {
  var norm = normalizeGeoPresetKey(key);
  if (norm && GEO_PRESETS[norm]) return GEO_PRESETS[norm].label;
  if (norm === "custom") return "Custom URLs";
  return "Default";
}

function detectGeoPresetFromInputs() {
  var ipEl = document.getElementById("geoIpUrlInput");
  var siteEl = document.getElementById("geoSiteUrlInput");
  var ipUrl = ipEl ? ipEl.value.trim() : "";
  var siteUrl = siteEl ? siteEl.value.trim() : "";
  var keys = ["chocolate4u", "fdeghy", "loyalsoldier"];
  for (var i = 0; i < keys.length; i++) {
    var k = keys[i];
    if (ipUrl === GEO_PRESETS[k].geoip && siteUrl === GEO_PRESETS[k].geosite) {
      return k;
    }
  }
  return "custom";
}

function syncGeoSourceSelection() {
  var selected = detectGeoPresetFromInputs();
  var selEl = document.getElementById("geoSourceSel");
  if (selEl) { selEl.value = selected; }

  var keys = ["chocolate4u", "fdeghy", "loyalsoldier"];
  for (var i = 0; i < keys.length; i++) {
    var k = keys[i];
    var btn = document.getElementById("geoPreset-" + k);
    if (btn) {
      btn.className = (selected === k) ? "np-btn btn-sm btn-active" : "np-btn btn-sm";
    }
  }

  var hintEl = document.getElementById("geoSourceHint");
  var updBtn = document.getElementById("btnUpdateGeo");
  var instNorm = normalizeGeoPresetKey(installedGeoSource);
  var switching = !!(instNorm && selected !== instNorm);
  if (hintEl) {
    if (switching && selected !== "custom") {
      hintEl.innerHTML = "Selected <b>" + esc(geoSourceLabel(selected)) + "</b> (installed: " + esc(geoSourceLabel(instNorm)) + "). Tap <b>Switch &amp; Update Geo Files</b> to download and apply.";
    } else if (selected !== "custom") {
      hintEl.innerHTML = "Active preset: <b>" + esc(geoSourceLabel(selected)) + "</b>. Tap <b>Update Geo Files</b> to fetch the latest release.";
    } else {
      hintEl.innerHTML = "Using custom GeoIP / GeoSite URLs. Tap <b>Update Geo Files</b> to download.";
    }
  }
  if (updBtn && !updBtn.disabled) {
    updBtn.innerHTML = switching ? "Switch &amp; Update Geo Files" : "Update Geo Files";
  }
}

function loadGeo() {
  req("GET", "/api/geo", null, function (code, text) {
    if (code !== 200) { return; }
    var d = JSON.parse(text);
    document.getElementById("geoDomainStrategySel").value = d.domain_strategy || "IPIfNonMatch";
    document.getElementById("geoDomainMatcherSel").value = d.domain_matcher || "hybrid";
    document.getElementById("geoBypassIranChk").checked = (d.bypass_iran !== false);
    document.getElementById("geoBypassCNChk").checked = (d.bypass_cn !== false);
    document.getElementById("geoBlockAdsChk").checked = (d.block_ads !== false);

    document.getElementById("geoDirectDomains").value = (d.direct_domains || []).join("\n");
    document.getElementById("geoDirectIPs").value = (d.direct_ips || []).join("\n");
    document.getElementById("geoProxyDomains").value = (d.proxy_domains || []).join("\n");
    document.getElementById("geoProxyIPs").value = (d.proxy_ips || []).join("\n");
    document.getElementById("geoBlockDomains").value = (d.block_domains || []).join("\n");
    document.getElementById("geoBlockIPs").value = (d.block_ips || []).join("\n");
    var bipEl = document.getElementById("bypassIpsInput");
    if (bipEl) bipEl.value = (d.bypass_ips || []).join("\n");

    document.getElementById("geoIpUrlInput").value = d.geoip_url || "";
    document.getElementById("geoSiteUrlInput").value = d.geosite_url || "";
    var geoInsEl = document.getElementById("geoInsecureChk");
    if (geoInsEl) geoInsEl.checked = !!d.insecure;

    installedGeoSource = d.installed_geo_source || d.geo_source || "";
    var badgeEl = document.getElementById("geoSourceBadge");
    if (badgeEl) {
      var instKey = normalizeGeoPresetKey(installedGeoSource);
      var shortLbl = (instKey && GEO_PRESETS[instKey]) ? GEO_PRESETS[instKey].shortLabel : geoSourceLabel(instKey);
      badgeEl.innerHTML = esc(shortLbl);
    }
    syncGeoSourceSelection();

    var assetDir = (d.assets && d.assets.asset_dir) || "";
    document.getElementById("geoAssetMeta").innerHTML =
      "Last updated: " + (d.last_geo_update || "Never") + (assetDir ? (" | Path: " + esc(assetDir)) : "");

    var ipBox = document.getElementById("geoipStatus");
    if (ipBox) {
      if (d.assets && d.assets.geoip && d.assets.geoip.exists) {
        ipBox.innerHTML = esc(d.assets.geoip.size_formatted) + "<br><span class=\"text-muted\">" + esc(d.assets.geoip.mod_time) + "</span>";
      } else {
        ipBox.innerHTML = "<span class=\"text-danger\">Not installed</span>";
      }
    }

    var siteBox = document.getElementById("geositeStatus");
    if (siteBox) {
      if (d.assets && d.assets.geosite && d.assets.geosite.exists) {
        siteBox.innerHTML = esc(d.assets.geosite.size_formatted) + "<br><span class=\"text-muted\">" + esc(d.assets.geosite.mod_time) + "</span>";
      } else {
        siteBox.innerHTML = "<span class=\"text-danger\">Not installed</span>";
      }
    }
  });
}

function parseLines(id) {
  var val = document.getElementById(id).value;
  var arr = val.split("\n");
  var out = [];
  for (var i = 0; i < arr.length; i++) {
    var s = arr[i].trim();
    if (s) { out.push(s); }
  }
  return out;
}

function saveBypassIPs() {
  var list = parseLines("bypassIpsInput");
  showMsg("Updating bypass IP/CIDR rules...");
  req("POST", "/api/preferences", { bypass_ips: list }, function (code, text) {
    if (code === 200) {
      showMsg("Bypass IPs saved and routing applied.");
      loadGeo();
      refreshStatus();
    } else {
      var err = {};
      try { err = JSON.parse(text); } catch (e) { }
      showMsg("Bypass IP error: " + (err.error || text));
    }
  });
}

function saveGeo() {
  var selEl = document.getElementById("geoSourceSel");
  var body = {
    domain_strategy: document.getElementById("geoDomainStrategySel").value,
    domain_matcher: document.getElementById("geoDomainMatcherSel").value,
    bypass_iran: document.getElementById("geoBypassIranChk").checked,
    bypass_cn: document.getElementById("geoBypassCNChk").checked,
    block_ads: document.getElementById("geoBlockAdsChk").checked,
    direct_domains: parseLines("geoDirectDomains"),
    direct_ips: parseLines("geoDirectIPs"),
    proxy_domains: parseLines("geoProxyDomains"),
    proxy_ips: parseLines("geoProxyIPs"),
    block_domains: parseLines("geoBlockDomains"),
    block_ips: parseLines("geoBlockIPs"),
    bypass_ips: document.getElementById("bypassIpsInput") ? parseLines("bypassIpsInput") : [],
    geo_source: selEl ? selEl.value : "",
    geoip_url: document.getElementById("geoIpUrlInput").value.trim(),
    geosite_url: document.getElementById("geoSiteUrlInput").value.trim(),
    insecure: !!(document.getElementById("geoInsecureChk") && document.getElementById("geoInsecureChk").checked)
  };
  showMsg("Saving geo routing rules and updating engine...");
  req("POST", "/api/geo", body, function (code, text) {
    if (code === 200) {
      showMsg("Geo rules updated and proxy engine restarted.");
      loadGeo();
      refreshStatus();
    } else {
      var err = {};
      try { err = JSON.parse(text); } catch (e) { }
      showMsg("Geo rules error: " + (err.error || text));
    }
  });
}

function saveGeoSource() {
  var selEl = document.getElementById("geoSourceSel");
  var body = {
    geo_source: selEl ? selEl.value : "",
    geoip_url: document.getElementById("geoIpUrlInput").value.trim(),
    geosite_url: document.getElementById("geoSiteUrlInput").value.trim(),
    insecure: !!(document.getElementById("geoInsecureChk") && document.getElementById("geoInsecureChk").checked)
  };
  showMsg("Saving geo ruleset source URLs...");
  req("POST", "/api/geo", body, function (code, text) {
    if (code === 200) {
      showMsg("Geo source URLs saved.");
      loadGeo();
      refreshStatus();
    } else {
      var err = {};
      try { err = JSON.parse(text); } catch (e) { }
      showMsg("Geo source error: " + (err.error || text));
    }
  });
}

function updateGeoDatabases() {
  var btn = document.getElementById("btnUpdateGeo");
  if (btn) { btn.disabled = true; }
  var selEl = document.getElementById("geoSourceSel");
  var srcVal = selEl ? selEl.value : "";
  showMsg("Downloading GeoIP and GeoSite databases (" + geoSourceLabel(srcVal) + ") over direct WAN...");
  var body = {
    geo_source: srcVal,
    geoip_url: document.getElementById("geoIpUrlInput").value.trim(),
    geosite_url: document.getElementById("geoSiteUrlInput").value.trim(),
    insecure: !!(document.getElementById("geoInsecureChk") && document.getElementById("geoInsecureChk").checked)
  };
  req("POST", "/api/geo/update", body, function (code, text) {
    if (btn) { btn.disabled = false; }
    syncGeoSourceSelection();
    if (code === 200) {
      var res = {};
      try { res = JSON.parse(text); } catch (e) { }
      showMsg("Geo databases updated (" + geoSourceLabel(res.installed_geo_source || srcVal) + ").");
      loadGeo();
      refreshStatus();
    } else {
      var err = {};
      try { err = JSON.parse(text); } catch (e) { }
      showMsg("Geo update error: " + (err.error || text));
    }
  });
}

function onGeoSourceSelect(val) {
  if (val === "custom") {
    syncGeoSourceSelection();
    var ipEl = document.getElementById("geoIpUrlInput");
    if (ipEl) { ipEl.focus(); }
    return;
  }
  setGeoPreset(val);
}

function setGeoPreset(preset) {
  var key = normalizeGeoPresetKey(preset);
  if (key && GEO_PRESETS[key]) {
    document.getElementById("geoIpUrlInput").value = GEO_PRESETS[key].geoip;
    document.getElementById("geoSiteUrlInput").value = GEO_PRESETS[key].geosite;
  }
  syncGeoSourceSelection();
}

function toggleLocalhostProxy(checked) {
  showMsg(checked ? "Proxying this phone plus hotspot & USB..." : "Switching to tether-only gateway (hotspot & USB only)...");
  req("POST", "/api/localhost_proxy", { localhost_proxy: !!checked }, function (code, text) {
    if (code === 200) {
      showMsg(checked ? "Phone + hotspot proxy enabled." : "Tether-only gateway enabled.");
      refreshStatus();
    } else {
      showMsg("Error setting gateway policy: " + text);
      refreshStatus();
    }
  });
}

function toggleAllowInsecureVless(checked) {
  showMsg((checked ? "Enabling" : "Disabling") + " VLESS without TLS/encryption bypass...");
  req("POST", "/api/vless_insecure", { allow_insecure_vless: !!checked }, function (code, text) {
    if (code === 200) {
      showMsg("VLESS without TLS/encryption bypass " + (checked ? "enabled." : "disabled."));
      refreshStatus();
    } else {
      var err = text;
      try { err = JSON.parse(text).error || text; } catch (e) { }
      showMsg("Error updating VLESS switcher: " + err);
      refreshStatus();
    }
  });
}

function setAllowInsecureVless(val) {
  var el = document.getElementById("allowInsecureVlessChk");
  if (el) { el.checked = !!val; }
  toggleAllowInsecureVless(!!val);
}

function updatePref(payload, customSuccessMsg) {
  req("POST", "/api/preferences", payload, function (code, text) {
    if (code === 200) {
      if (customSuccessMsg) {
        showMsg(customSuccessMsg);
      } else if (typeof payload.kill_switch === "boolean") {
        showMsg(payload.kill_switch ? "Kill switch enabled: network will lock if proxy drops." : "Kill switch disabled.");
      } else if (payload.ipv6_mode) {
        showMsg("IPv6 policy set to " + payload.ipv6_mode.toUpperCase() + ".");
      } else if (typeof payload.block_quic === "boolean") {
        showMsg("Block QUIC (UDP 443) " + (payload.block_quic ? "enabled." : "disabled."));
      } else if (typeof payload.auto_start === "boolean") {
        showMsg("Start on boot " + (payload.auto_start ? "enabled." : "disabled."));
      } else if (typeof payload.oneplus_fix === "boolean") {
        showMsg("Auto Vendor GMS Fix " + (payload.oneplus_fix ? "enabled." : "disabled."));
      } else if (typeof payload.network_reapply === "boolean") {
        showMsg("Net-switch rule reapply " + (payload.network_reapply ? "enabled." : "disabled."));
      } else if (payload.proxy_stack) {
        showMsg("Proxy stack switched to " + String(payload.proxy_stack).toUpperCase() + ".");
      } else if (typeof payload.tun_mtu === "number") {
        showMsg("TUN MTU updated to " + payload.tun_mtu + ".");
      } else if (typeof payload.auto_ping_enabled === "boolean" || typeof payload.auto_ping_minutes === "number") {
        showMsg(payload.auto_ping_enabled === false
          ? "Background auto-ping turned off."
          : ("Background auto-ping set to every " + (payload.auto_ping_minutes || currentAutoPingMinutes || 5) + " min."));
      } else if (typeof payload.app_leak_guard === "boolean") {
        showMsg("Bypassed-app leak guard " + (payload.app_leak_guard ? "enabled." : "disabled."));
      } else {
        showMsg("Settings updated.");
      }
      refreshStatus();
    } else {
      var err = text;
      try { err = JSON.parse(text).error || text; } catch (e) { }
      showMsg("Preference error: " + err);
      refreshStatus();
    }
  });
}

function setIPv6Mode(mode) {
  currentIPv6Mode = mode;
  updatePref({ ipv6_mode: mode });
}

function cycleIPv6Mode() {
  var order = ["disable", "bypass", "proxy"];
  var idx = order.indexOf(currentIPv6Mode);
  var next = order[(idx + 1) % order.length];
  setIPv6Mode(next);
}

function cycleProxyMode() {
  var order = ["rule", "global", "direct"];
  var idx = order.indexOf(currentProxyMode);
  var next = order[(idx + 1) % order.length];
  setMode(next);
}

function openPickerSheet(kind) {
  activePickerSheet = kind || "";
  renderPickerSheet();
  var modal = document.getElementById("pickerSheetModal");
  if (modal) modal.className = "modal-bg sheet-backdrop";
}

function closePickerSheet() {
  activePickerSheet = "";
  var modal = document.getElementById("pickerSheetModal");
  if (modal) modal.className = "modal-bg sheet-backdrop hidden";
}

function selectPickerSheetValue(kind, val) {
  closePickerSheet();
  if (kind === "routing") {
    setMode(val);
  } else if (kind === "ipv6") {
    setIPv6Mode(val);
  } else if (kind === "stack") {
    currentProxyStack = val;
    updatePref({ proxy_stack: val });
  } else if (kind === "autoping") {
    var mins = parseInt(val, 10) || 0;
    if (mins <= 0) {
      currentAutoPingEnabled = false;
      updatePref({ auto_ping_enabled: false });
    } else {
      currentAutoPingEnabled = true;
      currentAutoPingMinutes = mins;
      updatePref({ auto_ping_enabled: true, auto_ping_minutes: mins });
    }
  }
}

function renderPickerSheet() {
  var titleEl = document.getElementById("pickerSheetTitle");
  var subEl = document.getElementById("pickerSheetSub");
  var box = document.getElementById("pickerSheetOptions");
  if (!box) return;

  var opts = [];
  var activeVal = "";
  if (activePickerSheet === "routing") {
    if (titleEl) titleEl.textContent = "Routing mode";
    if (subEl) subEl.textContent = "Choose how phone and tethered traffic is directed";
    activeVal = currentProxyMode || "rule";
    opts = [
      { value: "rule", title: "Rule", tag: "Recommended", desc: "Split traffic via Geo rules: bypass local/region traffic & block ads, proxy everything else." },
      { value: "global", title: "Global", tag: "All via tunnel", desc: "Force all phone and tethered hotspot/USB connections through the active proxy server." },
      { value: "direct", title: "Direct", tag: "No proxy", desc: "Bypass the proxy server completely and route all connections directly over WAN." }
    ];
  } else if (activePickerSheet === "ipv6") {
    if (titleEl) titleEl.textContent = "IPv6 routing";
    if (subEl) subEl.textContent = "Configure IPv6 netfilter handling policy";
    activeVal = currentIPv6Mode || "disable";
    opts = [
      { value: "disable", title: "Block", tag: "Leak safe", desc: "Drop all IPv6 traffic in ip6tables so apps cannot leak outside the IPv4 proxy tunnel." },
      { value: "bypass", title: "Bypass", tag: "Direct WAN", desc: "Allow native IPv6 connections to bypass the proxy and connect directly." },
      { value: "proxy", title: "Proxy", tag: "TPROXY v6", desc: "Route IPv6 packets into Xray TPROXY alongside IPv4 (requires IPv6-capable server)." }
    ];
  } else if (activePickerSheet === "stack") {
    if (titleEl) titleEl.textContent = "Proxy stack";
    if (subEl) subEl.textContent = "Choose packet interception architecture (Xray-core)";
    activeVal = currentProxyStack || "tproxy";
    opts = [
      { value: "tproxy", title: "TPROXY / REDIRECT", tag: "Kernel", desc: "Zero-copy kernel netfilter gateway with automatic REDIRECT fallback on older Android kernels." },
      { value: "tun", title: "TUN (hev-socks5-tunnel)", tag: currentTunAvailable ? "Ready" : "Missing binary", desc: "Virtual tun0 L3 interface bridged into Xray SOCKS5 — ideal when TPROXY is unavailable or restricted." }
    ];
  } else if (activePickerSheet === "autoping") {
    if (titleEl) titleEl.textContent = "Background auto-ping";
    if (subEl) subEl.textContent = "Automatically tests server latency in the background and keeps fastest on top";
    activeVal = currentAutoPingEnabled ? String(currentAutoPingMinutes || 5) : "0";
    opts = [
      { value: "0", title: "Off", tag: "Manual", desc: "Only measure server latencies when you tap Ping manually." },
      { value: "3", title: "Every 3 min", tag: "Fastest sync", desc: "Frequent latency refresh for rapidly changing networks." },
      { value: "5", title: "Every 5 min", tag: "Recommended", desc: "Balanced background latency refresh with minimal battery impact." },
      { value: "10", title: "Every 10 min", tag: "Battery saver", desc: "Periodic background check every 10 minutes." },
      { value: "15", title: "Every 15 min", tag: "Low power", desc: "Light background latency check every 15 minutes." }
    ];
  }

  var html = "";
  for (var i = 0; i < opts.length; i++) {
    var o = opts[i];
    var isAct = (activeVal === o.value);
    html += '<button type="button" class="ns-sheet-opt' + (isAct ? ' active' : '') + '" onclick="selectPickerSheetValue(\'' + escAttr(activePickerSheet) + '\',\'' + escAttr(o.value) + '\')">' +
      '<div class="ns-sheet-opt-copy">' +
        '<div class="ns-sheet-opt-top"><b>' + esc(o.title) + '</b><span class="ns-sheet-opt-tag">' + esc(o.tag) + '</span></div>' +
        '<span>' + esc(o.desc) + '</span>' +
      '</div>' +
      '<span class="ns-radio' + (isAct ? ' checked' : '') + '" aria-hidden="true">' + (isAct ? '<span class="ns-radio-dot"></span>' : '') + '</span>' +
    '</button>';
  }
  box.innerHTML = html;
}

function onTransportFieldChange() {
  transportDirty = true;
  syncTransportUI();
}

function syncTransportUI() {
  var fragChk = document.getElementById("fragEnabledChk");
  var fragOn = !!(fragChk && fragChk.checked);
  var fragIco = document.getElementById("fragIco");
  var fragSub = document.getElementById("fragEnabledSub");
  var fragPanel = document.getElementById("fragParamsPanel");
  var fragPkts = (document.getElementById("fragPacketsSel") || {}).value || "tlshello";
  var fragLen = (document.getElementById("fragLengthInput") || {}).value || "10-20";
  if (fragIco) fragIco.className = fragOn ? "ns-ico ns-ico-guard" : "ns-ico";
  if (fragSub) {
    fragSub.innerHTML = fragOn
      ? '<span class="ns-st-guard">On</span> &middot; Splits ClientHello (' + esc(fragPkts) + ', ' + esc(fragLen) + ' bytes)'
      : '<span class="ns-st-off">Off</span> &middot; Send standard unfragmented TLS frames';
  }
  if (fragPanel) fragPanel.className = fragOn ? "ns-panel" : "ns-panel hidden";

  var muxChk = document.getElementById("muxEnabledChk");
  var muxOn = !!(muxChk && muxChk.checked);
  var muxIco = document.getElementById("muxIco");
  var muxSub = document.getElementById("muxEnabledSub");
  var muxPanel = document.getElementById("muxParamsPanel");
  var muxConc = (document.getElementById("muxConcurrencyInput") || {}).value || "8";
  var muxXudp = (document.getElementById("muxXudpInput") || {}).value || "8";
  if (muxIco) muxIco.className = muxOn ? "ns-ico ns-ico-guard" : "ns-ico";
  if (muxSub) {
    muxSub.innerHTML = muxOn
      ? '<span class="ns-st-on">On</span> &middot; Concurrency ' + esc(muxConc) + ' &middot; XUDP ' + esc(muxXudp)
      : '<span class="ns-st-off">Off</span> &middot; Direct per-connection TCP/Vision streams';
  }
  if (muxPanel) muxPanel.className = muxOn ? "ns-panel" : "ns-panel hidden";
}

function saveTransportSettings() {
  var fragOn = !!(document.getElementById("fragEnabledChk") && document.getElementById("fragEnabledChk").checked);
  var fragPkts = ((document.getElementById("fragPacketsSel") || {}).value || "tlshello").trim() || "tlshello";
  var fragLen = ((document.getElementById("fragLengthInput") || {}).value || "10-20").trim() || "10-20";
  var fragInt = ((document.getElementById("fragIntervalInput") || {}).value || "10-20").trim() || "10-20";
  var muxOn = !!(document.getElementById("muxEnabledChk") && document.getElementById("muxEnabledChk").checked);
  var muxConc = parseInt((document.getElementById("muxConcurrencyInput") || {}).value, 10) || 8;
  var muxXudp = parseInt((document.getElementById("muxXudpInput") || {}).value, 10) || 8;
  var muxQuic = (document.getElementById("muxQuicSel") || {}).value || "reject";

  if (muxConc < 1) muxConc = 1;
  if (muxConc > 64) muxConc = 64;
  if (muxXudp < 1) muxXudp = 1;
  if (muxXudp > 64) muxXudp = 64;

  transportDirty = false;
  showMsg("Applying TLS Fragment & Mux settings...");
  updatePref({
    fragment_enabled: fragOn,
    fragment_packets: fragPkts,
    fragment_length: fragLen,
    fragment_interval: fragInt,
    mux_enabled: muxOn,
    mux_concurrency: muxConc,
    mux_xudp_concurrency: muxXudp,
    mux_quic_policy: muxQuic
  }, "Transport settings applied & Xray restarted.");
}

function onPortsFieldChange() {
  portsDirty = true;
  syncPortsUI();
}

function syncPortsUI() {
  var lanChk = document.getElementById("proxyLanChk");
  var lanOn = !!(lanChk && lanChk.checked);
  var lanSub = document.getElementById("proxyLanSub");
  if (lanSub) {
    lanSub.innerHTML = lanOn
      ? '<span class="ns-st-on">On</span> &middot; Binds 0.0.0.0 so tethered devices can connect'
      : '<span class="ns-st-off">Off</span> &middot; Loopback 127.0.0.1 only';
  }

  var authChk = document.getElementById("proxyAuthChk");
  var authOn = !!(authChk && authChk.checked);
  var authIco = document.getElementById("proxyAuthIco");
  var authSub = document.getElementById("proxyAuthSub");
  var authPanel = document.getElementById("proxyAuthCredsPanel");
  if (authIco) authIco.className = authOn ? "ns-ico ns-ico-guard" : "ns-ico";
  if (authSub) {
    authSub.innerHTML = authOn
      ? '<span class="ns-st-guard">On</span> &middot; Protects local ports with credentials'
      : '<span class="ns-st-off">Off</span> &middot; Open local access (noauth)';
  }
  if (authPanel) authPanel.className = authOn ? "ns-panel" : "ns-panel hidden";
}

function saveLocalProxySettings() {
  var socksPort = parseInt((document.getElementById("socksPortInput") || {}).value, 10) || 10808;
  var httpPort = parseInt((document.getElementById("httpPortInput") || {}).value, 10) || 10809;
  var tunMtu = parseInt((document.getElementById("tunMtuInput") || {}).value, 10) || 8500;
  var lanOn = !!(document.getElementById("proxyLanChk") && document.getElementById("proxyLanChk").checked);
  var authOn = !!(document.getElementById("proxyAuthChk") && document.getElementById("proxyAuthChk").checked);
  var userVal = ((document.getElementById("proxyUserInput") || {}).value || "").trim() || "nothing";
  var passVal = (document.getElementById("proxyPassInput") || {}).value || "";

  if (socksPort < 1024 || socksPort > 65535) socksPort = 10808;
  if (httpPort < 1024 || httpPort > 65535) httpPort = 10809;
  if (tunMtu < 1280 || tunMtu > 9000) tunMtu = 8500;

  portsDirty = false;
  showMsg("Updating local proxy ports & TUN MTU...");
  updatePref({
    local_socks_port: socksPort,
    local_http_port: httpPort,
    tun_mtu: tunMtu,
    local_proxy_lan: lanOn,
    local_proxy_auth: authOn,
    local_proxy_user: userVal,
    local_proxy_pass: passVal
  }, "Ports & TUN MTU updated (:" + socksPort + " / :" + httpPort + " · MTU " + tunMtu + ").");
}

function saveProbeDefaults() {
  var delayUrl = ((document.getElementById("delayTestUrlInput") || {}).value || "").trim() || "https://www.gstatic.com/generate_204";
  var speedUrl = ((document.getElementById("speedTestUrlInput") || {}).value || "").trim() || "https://speed.cloudflare.com/__down?bytes=10000000";
  var conc = parseInt((document.getElementById("pingConcurrencyInput") || {}).value, 10) || 5;
  if (conc < 1) conc = 1;
  if (conc > 20) conc = 20;

  probeDirty = false;
  updatePref({
    delay_test_url: delayUrl,
    speed_test_url: speedUrl,
    ping_concurrency: conc
  }, "Probe & benchmark URLs saved.");
}

function runGmsFix() {
  showMsg("Flushing vendor GMS firewall reject chains...");
  req("POST", "/api/fix_gms", {}, function (code, text) {
    if (code === 200) {
      var res = {};
      try { res = JSON.parse(text); } catch (e) { }
      showMsg("Vendor GMS firewall cleaned (" + (res.removed || 0) + " rules removed).");
    } else {
      showMsg("GMS fix error: " + text);
    }
  });
}

function runHeroProbe(silent) {
  if (window.nothingProxyProbing) return;
  window.nothingProxyProbing = true;
  var pBtn = document.getElementById("heroProbeBtn");
  if (pBtn) { pBtn.disabled = true; pBtn.textContent = "Probing"; }
  if (window.syncHeroBannerState) window.syncHeroBannerState();

  req("GET", "/api/connectivity", null, function (code, text) {
    window.nothingProxyProbing = false;
    if (pBtn) { pBtn.disabled = false; pBtn.textContent = "Probe"; }
    if (code !== 200) {
      window.nothingProxyProbeState = "failed";
      if (window.syncHeroBannerState) window.syncHeroBannerState();
      if (!silent) showMsg("Probe failed: " + text);
      return;
    }
    var d = {};
    try { d = JSON.parse(text); } catch (e) { }
    var g = d.google || {};
    var gh = d.github || {};
    updateDiagnosticsProbeCells(g, gh);
    if (g.status === "Proxy stopped" || (currentStatusData && !currentStatusData.running)) {
      window.nothingProxyProbeState = "untested";
      if (!silent) showMsg("Tunnel is currently stopped.");
    } else if (g.reachable || gh.reachable) {
      window.nothingProxyProbeState = "verified";
      var latTxt = g.reachable ? (g.latency_ms + " ms") : (gh.latency_ms + " ms");
      if (!silent) showMsg("Tunnel verified (" + latTxt + ").");
    } else {
      window.nothingProxyProbeState = "failed";
      showMsg("Probe failed: tunnel unreachable.");
    }
    if (window.syncHeroBannerState) window.syncHeroBannerState();
    refreshStatus();
  });
}

function runDiagnostics() {
  var btn = document.getElementById("btnRunDiagnostics");
  var listEl = document.getElementById("diagChecksList");
  if (btn) { btn.disabled = true; btn.textContent = "Checking..."; }
  if (listEl) listEl.innerHTML = '<div class="node-meta-mono">Running Xray config validation, Geo, TUN &amp; port checks...</div>';
  req("GET", "/api/diagnostics", null, function (code, text) {
    if (btn) { btn.disabled = false; btn.textContent = "Run Diagnostics"; }
    if (code !== 200) {
      if (listEl) listEl.innerHTML = '<div class="node-meta-mono">Diagnostics request failed: ' + esc(text) + '</div>';
      showMsg("Diagnostics error: " + text);
      return;
    }
    var rep = {};
    try { rep = JSON.parse(text); } catch (e) { }
    var checks = rep.checks || [];
    if (!checks.length) {
      if (listEl) listEl.innerHTML = '<div class="node-meta-mono">No diagnostic checks returned.</div>';
      return;
    }
    var html = "";
    for (var i = 0; i < checks.length; i++) {
      var c = checks[i];
      var st = (c.status === "error" || c.status === "warn") ? c.status : "ok";
      html += '<div class="diag-row">' +
        '<span class="diag-dot ' + st + '" aria-hidden="true"></span>' +
        '<div class="diag-copy"><b>' + esc(c.label || c.id || "Check") + '</b><span>' + esc(c.detail || "") + '</span></div>' +
      '</div>';
    }
    if (listEl) listEl.innerHTML = html;
    showMsg(rep.ok ? "All pre-start diagnostics passed." : "Diagnostics found issues — review details above.");
  });
}

function updateDiagnosticsProbeCells(g, gh) {
  var gVal = document.getElementById("probeGoogleVal");
  var gSub = document.getElementById("probeGoogleSub");
  var ghVal = document.getElementById("probeGithubVal");
  var ghSub = document.getElementById("probeGithubSub");
  if (gVal) gVal.innerHTML = g.reachable ? (g.latency_ms + " ms") : "Unreachable";
  if (gSub) gSub.innerHTML = esc(g.status || (g.reachable ? "HTTP 204" : "Timeout"));
  if (ghVal) ghVal.innerHTML = gh.reachable ? (gh.latency_ms + " ms") : "Unreachable";
  if (ghSub) ghSub.innerHTML = esc(gh.status || (gh.reachable ? "HTTP 200" : "Timeout"));
}

function checkConnectivity() {
  var btn = document.getElementById("btnRunConnectivity");
  if (btn) { btn.disabled = true; btn.innerHTML = "Probing..."; }
  req("GET", "/api/connectivity", null, function (code, text) {
    if (btn) { btn.disabled = false; btn.innerHTML = "Run Check"; }
    if (code !== 200) {
      showMsg("Probe error: " + text);
      return;
    }
    var d = {};
    try { d = JSON.parse(text); } catch (e) { }
    var g = d.google || {};
    var gh = d.github || {};
    updateDiagnosticsProbeCells(g, gh);
    if (g.status === "Proxy stopped") {
      window.nothingProxyProbeState = "untested";
    } else if (g.reachable || gh.reachable) {
      window.nothingProxyProbeState = "verified";
    } else {
      window.nothingProxyProbeState = "failed";
    }
    if (window.syncHeroBannerState) window.syncHeroBannerState();
    showMsg((g.reachable || gh.reachable) ? "Connectivity check completed." : "Probe finished: tunnel unreachable.");
  });
}

function checkXrayUpdate() {
  var btn = document.getElementById("btnCheckXrayUpd");
  var sub = document.getElementById("xrayUpdSub");
  var applyBtn = document.getElementById("btnApplyXrayUpd");
  if (btn) { btn.disabled = true; btn.innerHTML = "Checking..."; }
  req("GET", "/api/xray/update", null, function (code, text) {
    if (btn) { btn.disabled = false; btn.innerHTML = "Check Updates"; }
    if (code !== 200) {
      var err = text;
      try { err = JSON.parse(text).error || text; } catch (e) { }
      showMsg("Update check failed: " + err);
      return;
    }
    var res = JSON.parse(text);
    var cur = document.getElementById("xrayUpdCur");
    if (cur) cur.innerHTML = "Installed: " + esc(res.current_version || "--");
    if (res.update_available) {
      if (sub) sub.innerHTML = "Latest GitHub release: " + esc(res.latest_version) + " available";
      if (applyBtn) applyBtn.className = "np-btn btn-green btn-sm";
      showMsg("Update available: Xray-core " + res.latest_version);
    } else {
      if (sub) sub.innerHTML = "Up to date (" + esc(res.latest_version || res.current_version) + ")";
      if (applyBtn) applyBtn.className = "np-btn btn-green btn-sm hidden";
      showMsg("Xray-core is already on the latest version.");
    }
  });
}

function applyXrayUpdate() {
  var btnCheck = document.getElementById("btnCheckXrayUpd");
  var btnApply = document.getElementById("btnApplyXrayUpd");
  if (btnCheck) btnCheck.disabled = true;
  if (btnApply) { btnApply.disabled = true; btnApply.innerHTML = "Updating..."; }
  showMsg("Downloading latest Xray-core binary over direct WAN...");
  req("POST", "/api/xray/update", { action: "update" }, function (code, text) {
    if (btnCheck) btnCheck.disabled = false;
    if (btnApply) { btnApply.disabled = false; btnApply.innerHTML = "Update Core"; }
    if (code === 200) {
      var res = JSON.parse(text);
      var cur = document.getElementById("xrayUpdCur");
      var sub = document.getElementById("xrayUpdSub");
      if (cur) cur.innerHTML = "Installed: " + esc(res.current_version || res.latest_version || "--");
      if (sub) sub.innerHTML = "Updated to " + esc(res.latest_version || "latest") + (res.restarted ? " (restarted)" : "");
      if (btnApply) btnApply.className = "np-btn btn-green btn-sm hidden";
      showMsg("Xray-core updated to " + (res.latest_version || "latest") + ".");
      refreshStatus();
    } else {
      var err = text;
      try { err = JSON.parse(text).error || text; } catch (e) { }
      showMsg("Xray update failed: " + err);
    }
  });
}

function importClashRuleSet() {
  var urlEl = document.getElementById("clashRuleUrlInput");
  var tgtEl = document.getElementById("clashRuleTargetSel");
  var btn = document.getElementById("btnImportClashRules");
  var insEl = document.getElementById("geoInsecureChk");
  var urlVal = urlEl ? urlEl.value.trim() : "";
  var targetVal = tgtEl ? tgtEl.value : "proxy";
  var insecure = !!(insEl && insEl.checked);
  if (!urlVal) {
    showMsg("Enter a Clash rule-set URL first.");
    return;
  }
  if (btn) { btn.disabled = true; btn.innerHTML = "Importing..."; }
  showMsg("Fetching Clash rule-set over direct WAN...");
  req("POST", "/api/geo/import_clash", { url: urlVal, target: targetVal, insecure: insecure }, function (code, text) {
    if (btn) { btn.disabled = false; btn.innerHTML = "Import Rules"; }
    if (code === 200) {
      var res = {};
      try { res = JSON.parse(text); } catch (e) { }
      if (urlEl) urlEl.value = "";
      showMsg("Imported " + (res.imported_domains || 0) + " domains & " + (res.imported_ips || 0) + " IPs into " + targetVal.toUpperCase() + ".");
      loadGeo();
      refreshStatus();
    } else {
      var err = text;
      try { err = JSON.parse(text).error || text; } catch (e) { }
      showMsg("Clash import error: " + err);
    }
  });
}

function applyTrafficData(tr) {
  if (!tr) return;
  var elNetIn = document.getElementById("statCardNetIn");
  var elNetInTot = document.getElementById("statCardNetInTotal");
  var elNetOut = document.getElementById("statCardNetOut");
  var elNetOutTot = document.getElementById("statCardNetOutTotal");
  var elNetIfs = document.getElementById("statCardNetIfs");
  if (elNetIn) elNetIn.innerHTML = esc(tr.rx_speed_str || "0 B/s");
  if (elNetInTot) elNetInTot.innerHTML = "Total: " + esc(tr.rx_total_str || "0 B");
  if (elNetOut) elNetOut.innerHTML = esc(tr.tx_speed_str || "0 B/s");
  if (elNetOutTot) elNetOutTot.innerHTML = "Total: " + esc(tr.tx_total_str || "0 B");
  if (elNetIfs) {
    var ifList = tr.interfaces || [];
    elNetIfs.innerHTML = ifList.length ? esc(ifList.join(", ")) : (tr.available ? "Idle interface" : "Interface unavailable");
  }
}

function updateActiveNodeCard(actNode, totalNodes, totalSubs) {
  var elCardNode = document.getElementById("statCardActiveNode");
  if (elCardNode) {
    if (actNode) {
      var lat = (actNode.latency_ms > 0) ? (actNode.latency_ms + " ms") : "--";
      elCardNode.innerHTML = "<b>" + esc(actNode.name) + "</b> &bull; " +
        esc(actNode.protocol.toUpperCase()) + " &bull; " + esc(actNode.address) + ":" + actNode.port +
        " &bull; Latency: " + lat;
    } else {
      elCardNode.innerHTML = '<span class="text-warn">No proxy node currently active</span>';
    }
  }
  var hs = document.getElementById("heroNodeSub");
  if (hs) {
    if (actNode) {
      var info = window.detectServerCountry ? window.detectServerCountry(actNode.name, actNode.address) : { name: "" };
      var subParts = [];
      if (info.name) subParts.push(info.name);
      subParts.push(actNode.address + ":" + actNode.port);
      subParts.push(String(actNode.protocol || "").toUpperCase());
      if (typeof actNode.speed_mbps === "number" && actNode.speed_mbps > 0) {
        subParts.push(actNode.speed_mbps.toFixed(1) + " Mbps");
      }
      hs.textContent = subParts.join(" \u00b7 ");
    } else {
      hs.textContent = totalNodes + " server" + (totalNodes === 1 ? "" : "s") +
        (totalSubs ? " \u00b7 " + totalSubs + " subscription" + (totalSubs > 1 ? "s" : "") : "");
    }
  }
}

function applyStatusData(d) {
  if (!d) return;
  currentStatusData = d;

  window.nothingProxyProbeState = d.probe_state || (d.running ? "verified" : "untested");
  window.nothingProxyUptimeSec = d.running ? (Number(d.uptime_sec) || 0) : 0;
  window.nothingProxyUptimeSyncMs = Date.now();

  var b = document.getElementById("statusBadge");
  if (b) {
    b.innerHTML = d.running ? "RUNNING" : "STOPPED";
  }
  if (window.syncHeroBannerState) window.syncHeroBannerState();

  var verEl = document.getElementById("modVerBadge");
  if (verEl) verEl.innerHTML = esc(d.module_version || "v1.2.0");

  var activeStack = String(d.active_stack || d.proxy_stack || "").toLowerCase();
  var netShort = (activeStack === "tun")
    ? "TUN"
    : String(d.net_mode || "TPROXY").replace(/\s*\(.*?\)/, "");
  var socksPortNum = d.local_socks_port || 10808;
  var metaTags = [
    "Xray " + esc(d.xray_version || "Unknown"),
    esc(netShort)
  ];
  if (d.fragment_enabled) metaTags.push("Frag");
  if (d.mux_enabled) metaTags.push("Mux");
  var metaEl = document.getElementById("metaLine");
  if (metaEl) {
    metaEl.innerHTML = metaTags.join(" &middot; ");
  }

  var sysDot = document.getElementById("sysConnDot");
  if (sysDot) {
    sysDot.className = d.running ? "ns-conn-dot is-live" : "ns-conn-dot";
  }

  var batText = (typeof d.battery_pct === "number" && d.battery_pct >= 0) ? (d.battery_pct + "%") : "N/A";
  var elBat = document.getElementById("statBattery");
  if (elBat) elBat.innerHTML = batText;
  var elCardBat = document.getElementById("statCardBattery");
  if (elCardBat) elCardBat.innerHTML = batText;
  var elCardBatSt = document.getElementById("statCardBatteryStatus");
  if (elCardBatSt) elCardBatSt.innerHTML = esc(d.battery_status || "Standard");

  var modCPU = (typeof d.module_cpu === "number") ? (d.module_cpu.toFixed(1) + "%") : "--";
  var modRAM = d.module_ram_str || "--";
  var elCardModCPU = document.getElementById("statCardModuleCPU");
  if (elCardModCPU) elCardModCPU.innerHTML = "CPU " + modCPU;
  var elCardModRAM = document.getElementById("statCardModuleRAM");
  if (elCardModRAM) elCardModRAM.innerHTML = esc(modRAM) + " &middot; PID " + d.daemon_pid;

  var xrayRunning = (d.xray_pid > 0);
  var xrayCPU = xrayRunning ? ((typeof d.xray_cpu === "number") ? (d.xray_cpu.toFixed(1) + "%") : "--") : "Stopped";
  var xrayRAM = xrayRunning ? (d.xray_ram_str || "--") : "0 B";
  var elCardXrayCPU = document.getElementById("statCardXrayCPU");
  if (elCardXrayCPU) elCardXrayCPU.innerHTML = xrayRunning ? ("CPU " + xrayCPU) : "Stopped";
  var elCardXrayRAM = document.getElementById("statCardXrayRAM");
  if (elCardXrayRAM) elCardXrayRAM.innerHTML = esc(xrayRAM) + (xrayRunning ? (" &middot; PID " + d.xray_pid) : "");

  var elCardPIDs = document.getElementById("statCardPIDs");
  if (elCardPIDs) elCardPIDs.innerHTML = "M:" + d.daemon_pid + " | X:" + (d.xray_pid || "--");
  var elCardNet = document.getElementById("statCardNetMode");
  if (elCardNet) elCardNet.innerHTML = esc(d.net_mode || "--");

  applyTrafficData(d.traffic || {});

  var nds = d.nodes || [];
  var actNode = null;
  for (var ni = 0; ni < nds.length; ni++) {
    if (nds[ni].id === d.active_node) { actNode = nds[ni]; break; }
  }
  updateActiveNodeCard(actNode, nds.length, (d.subscriptions || []).length);

  currentProxyStack = (d.proxy_stack === "tun") ? "tun" : "tproxy";
  currentTunAvailable = !!d.tun_available;
  var elStackVal = document.getElementById("settingsStackVal");
  var elStackSub = document.getElementById("settingsStackSub");
  if (elStackVal) elStackVal.textContent = (currentProxyStack === "tun") ? "TUN" : "TPROXY";
  if (elStackSub) {
    elStackSub.innerHTML = (currentProxyStack === "tun")
      ? (currentTunAvailable
        ? ('<span class="ns-st-on">TUN</span> &middot; hev-socks5-tunnel (MTU ' + (d.tun_mtu || 8500) + ')')
        : '<span class="ns-st-guard">TUN selected</span> &middot; hev-socks5-tunnel binary missing')
      : "Kernel TPROXY / REDIRECT transparent gateway";
  }

  currentAutoPingEnabled = (d.auto_ping_enabled !== false);
  currentAutoPingMinutes = d.auto_ping_minutes || 5;
  var elAutoPingVal = document.getElementById("settingsAutoPingVal");
  var elAutoPingSub = document.getElementById("settingsAutoPingSub");
  if (elAutoPingVal) elAutoPingVal.textContent = currentAutoPingEnabled ? (currentAutoPingMinutes + " min") : "Off";
  if (elAutoPingSub) {
    elAutoPingSub.innerHTML = currentAutoPingEnabled
      ? "Continuously measures servers &amp; ranks fastest on top"
      : '<span class="ns-st-off">Off</span> &middot; Manual latency tests only';
  }

    // Tether-only gateway is inverted relative to localhost_proxy
    var localOn = (d.localhost_proxy !== false);
    var tetherOnly = !localOn;
    var chk = document.getElementById("localhostProxyChk");
    if (chk) { chk.checked = tetherOnly; }
    var tetherIco = document.getElementById("tetherOnlyIco");
    if (tetherIco) tetherIco.className = tetherOnly ? "ns-ico ns-ico-guard" : "ns-ico";
    var elLocalSub = document.getElementById("settingsLocalSub");
    if (elLocalSub) {
      elLocalSub.innerHTML = tetherOnly
        ? '<span class="ns-st-guard">On</span> &middot; Skips this phone; proxies hotspot &amp; USB only'
        : '<span class="ns-st-off">Off</span> &middot; Proxies this phone plus hotspot &amp; USB';
    }

    var vlessOn = !!d.allow_insecure_vless;
    var vlessChk = document.getElementById("allowInsecureVlessChk");
    if (vlessChk) { vlessChk.checked = vlessOn; }
    var elVlessSub = document.getElementById("settingsVlessSub");
    if (elVlessSub) {
      elVlessSub.innerHTML = vlessOn
        ? '<span class="ns-st-on">On</span> &middot; Permits VLESS nodes without TLS or Reality'
        : '<span class="ns-st-off">Off</span> &middot; Require TLS, Reality, or encryption';
    }
    var vlessAlert = document.getElementById("vlessInsecureAlert");
    if (vlessAlert) {
      vlessAlert.className = (d.vless_insecure_needed && !vlessOn) ? "alert-warn" : "alert-warn hidden";
    }

    var killOn = !!d.kill_switch;
    var killChk = document.getElementById("killSwitchChk");
    if (killChk) killChk.checked = killOn;
    var killIco = document.getElementById("killSwitchIco");
    if (killIco) killIco.className = killOn ? "ns-ico ns-ico-guard" : "ns-ico";
    var elKillSub = document.getElementById("settingsKillSub");
    if (elKillSub) {
      elKillSub.innerHTML = killOn
        ? '<span class="ns-st-guard">Armed</span> &middot; Blocks network if proxy drops'
        : '<span class="ns-st-off">Off</span> &middot; Kill network on disconnect to avoid leaks';
    }

    var quicOn = (d.block_quic !== false);
    var blockQuicChk = document.getElementById("blockQuicChk");
    if (blockQuicChk) blockQuicChk.checked = quicOn;
    var quicIco = document.getElementById("blockQuicIco");
    if (quicIco) quicIco.className = quicOn ? "ns-ico ns-ico-guard" : "ns-ico";
    var elQuicSub = document.getElementById("settingsQuicSub");
    if (elQuicSub) {
      elQuicSub.innerHTML = quicOn
        ? '<span class="ns-st-guard">On</span> &middot; Forces HTTP/3 down to TCP to stop leaks'
        : '<span class="ns-st-off">Off</span> &middot; Allow native UDP 443 QUIC packets';
    }

    var netReapplyOn = (d.network_reapply !== false);
    var netReapplyChk = document.getElementById("networkReapplyChk");
    if (netReapplyChk) netReapplyChk.checked = netReapplyOn;
    var elNetReapplySub = document.getElementById("settingsNetReapplySub");
    if (elNetReapplySub) {
      elNetReapplySub.innerHTML = netReapplyOn
        ? '<span class="ns-st-on">On</span> &middot; Re-arms netfilter on Wi-Fi &harr; 4G/5G switch'
        : '<span class="ns-st-off">Off</span> &middot; Rely on 30s watchdog poll only';
    }

    var bootOn = (d.auto_start !== false);
    var autoStartChk = document.getElementById("autoStartChk");
    if (autoStartChk) autoStartChk.checked = bootOn;
    var elBootSub = document.getElementById("settingsBootSub");
    if (elBootSub) {
      elBootSub.innerHTML = bootOn
        ? '<span class="ns-st-on">On</span> &middot; Launch automatically on Magisk boot'
        : '<span class="ns-st-off">Off</span> &middot; Start manually after reboot';
    }

    var gmsOn = !!d.oneplus_fix;
    var oneplusChk = document.getElementById("oneplusFixChk");
    if (oneplusChk) oneplusChk.checked = gmsOn;
    var elGmsSub = document.getElementById("settingsGmsSub");
    if (elGmsSub) {
      elGmsSub.innerHTML = gmsOn
        ? '<span class="ns-st-on">On</span> &middot; Auto-flush OnePlus, ColorOS &amp; RedMagic'
        : '<span class="ns-st-off">Off</span> &middot; Flush fw_OUTPUT &amp; zte_fw_gms drops';
    }

    // Settings Hub Transport & Ports summary
    var fragActive = !!d.fragment_enabled;
    var muxActive = !!d.mux_enabled;
    var stTransIco = document.getElementById("settingsTransportIco");
    var stTransVal = document.getElementById("settingsTransportVal");
    if (stTransIco) stTransIco.className = (fragActive || muxActive) ? "ns-ico ns-ico-guard" : "ns-ico";
    if (stTransVal) {
      stTransVal.textContent = (fragActive && muxActive)
        ? "Frag · Mux"
        : (fragActive ? "Fragment" : (muxActive ? "Mux" : "Off"));
    }

    var httpPortNum = d.local_http_port || 10809;
    var stPortsSub = document.getElementById("settingsPortsSub");
    var stPortsVal = document.getElementById("settingsPortsVal");
    if (stPortsSub) {
      stPortsSub.innerHTML = "SOCKS5 :" + socksPortNum + " &middot; HTTP :" + httpPortNum + (d.local_proxy_lan ? " &middot; LAN open" : "");
    }
    if (stPortsVal) {
      stPortsVal.textContent = d.local_proxy_auth ? "Auth" : (":" + socksPortNum);
    }

    currentIPv6Mode = d.ipv6_mode || "disable";
    var elIpv6Sub = document.getElementById("settingsIpv6Sub");
    var elIpv6Val = document.getElementById("settingsIpv6Val");
    if (elIpv6Sub) {
      elIpv6Sub.innerHTML = currentIPv6Mode === "proxy"
        ? "Tunnel IPv6 through Xray TPROXY"
        : currentIPv6Mode === "bypass"
          ? "Allow native IPv6 outside proxy"
          : "Drops IPv6 packets to prevent leaks";
    }
    if (elIpv6Val) {
      elIpv6Val.textContent = currentIPv6Mode === "proxy" ? "Proxy" : (currentIPv6Mode === "bypass" ? "Bypass" : "Block");
    }

    currentProxyMode = d.proxy_mode || "rule";
    var elHeroMode = document.getElementById("heroMode");
    if (elHeroMode) {
      elHeroMode.textContent = currentProxyMode.charAt(0).toUpperCase() + currentProxyMode.slice(1);
    }
    var elRouteSub = document.getElementById("settingsRoutingSub");
    var elRouteVal = document.getElementById("settingsRoutingVal");
    if (elRouteSub) {
      elRouteSub.innerHTML = currentProxyMode === "global"
        ? "Force all traffic through active server"
        : currentProxyMode === "direct"
          ? "Bypass proxy for all traffic"
          : "Split via geo &amp; bypass rules, proxy rest";
    }
    if (elRouteVal) {
      elRouteVal.textContent = currentProxyMode === "global" ? "Global" : (currentProxyMode === "direct" ? "Direct" : "Rule");
    }

    var stDnsVal = document.getElementById("settingsDnsVal");
    var stDnsBadge = document.getElementById("settingsDnsBadge");
    if (d.dns) {
      if (stDnsVal) stDnsVal.innerHTML = esc(summarizeDnsHost(d.dns.remote_dns)) + " &middot; Port 53 intercept " + (d.dns.dns_redirect !== false ? "On" : "Off");
      if (stDnsBadge) stDnsBadge.textContent = (d.dns.dns_redirect !== false) ? "Port 53" : "Direct";
    }

    var stGeoSub = document.getElementById("settingsGeoSub");
    var stGeoVal = document.getElementById("settingsGeoVal");
    if (d.geo) {
      var adsOn = (d.geo.block_ads !== false);
      if (stGeoSub) stGeoSub.innerHTML = "Ad block " + (adsOn ? "On" : "Off") + " &middot; Clash rule-set import";
      if (stGeoVal) {
        var gKey = normalizeGeoPresetKey(d.geo.installed_geo_source || d.geo.geo_source);
        stGeoVal.textContent = (gKey && GEO_PRESETS[gKey]) ? GEO_PRESETS[gKey].shortLabel : "Custom";
      }
    }

    var stSysVal = document.getElementById("settingsSysVal");
    if (stSysVal) stSysVal.textContent = d.running ? "Live" : "Idle";

    var stCfgVal = document.getElementById("settingsCfgVal");
    if (stCfgVal) stCfgVal.textContent = String(nds.length);

    var stFooter = document.getElementById("settingsFooterMeta");
    if (stFooter) {
      stFooter.innerHTML = "NOTHING PROXY &middot; " + esc(String(d.module_version || "v1.0.0").toUpperCase()) + " &middot; XRAY " + esc(d.xray_version || "--");
    }
    var xrayUpdCur = document.getElementById("xrayUpdCur");
    if (xrayUpdCur && xrayUpdCur.innerHTML === "Installed: --") {
      xrayUpdCur.innerHTML = "Installed: " + esc(d.xray_version || "--");
    }

    if (d.private_dns !== undefined) {
      syncPrivateDnsBanner(d.private_dns);
    }
    if (!dnsInitialized && d.dns) {
      applyDNSUI(d.dns, d.private_dns);
      dnsInitialized = true;
    }

    if (!transportDirty || !transportInitialized) {
      if (document.getElementById("fragEnabledChk")) document.getElementById("fragEnabledChk").checked = fragActive;
      if (document.getElementById("fragPacketsSel")) document.getElementById("fragPacketsSel").value = d.fragment_packets || "tlshello";
      if (document.getElementById("fragLengthInput")) document.getElementById("fragLengthInput").value = d.fragment_length || "10-20";
      if (document.getElementById("fragIntervalInput")) document.getElementById("fragIntervalInput").value = d.fragment_interval || "10-20";
      if (document.getElementById("muxEnabledChk")) document.getElementById("muxEnabledChk").checked = muxActive;
      if (document.getElementById("muxConcurrencyInput")) document.getElementById("muxConcurrencyInput").value = d.mux_concurrency || 8;
      if (document.getElementById("muxXudpInput")) document.getElementById("muxXudpInput").value = d.mux_xudp_concurrency || 8;
      if (document.getElementById("muxQuicSel")) document.getElementById("muxQuicSel").value = d.mux_quic_policy || "reject";
      syncTransportUI();
      transportInitialized = true;
    }

    if (!portsDirty || !portsInitialized) {
      if (document.getElementById("socksPortInput")) document.getElementById("socksPortInput").value = socksPortNum;
      if (document.getElementById("httpPortInput")) document.getElementById("httpPortInput").value = httpPortNum;
      if (document.getElementById("tunMtuInput")) document.getElementById("tunMtuInput").value = d.tun_mtu || 8500;
      if (document.getElementById("proxyLanChk")) document.getElementById("proxyLanChk").checked = !!d.local_proxy_lan;
      if (document.getElementById("proxyAuthChk")) document.getElementById("proxyAuthChk").checked = !!d.local_proxy_auth;
      if (document.getElementById("proxyUserInput")) document.getElementById("proxyUserInput").value = d.local_proxy_user || "nothing";
      if (document.getElementById("proxyPassInput")) document.getElementById("proxyPassInput").value = d.local_proxy_pass || "";
      syncPortsUI();
      portsInitialized = true;
    }

    if (!probeDirty || !probeInitialized) {
      if (document.getElementById("delayTestUrlInput")) document.getElementById("delayTestUrlInput").value = d.delay_test_url || "https://www.gstatic.com/generate_204";
      if (document.getElementById("speedTestUrlInput")) document.getElementById("speedTestUrlInput").value = d.speed_test_url || "https://speed.cloudflare.com/__down?bytes=10000000";
      if (document.getElementById("pingConcurrencyInput")) document.getElementById("pingConcurrencyInput").value = d.ping_concurrency || 5;
      probeInitialized = true;
    }

    cachedSubs = d.subscriptions || [];
    renderSubs(cachedSubs, d.last_sub_update);

    var totalSubNodes = 0;
    for (var si = 0; si < cachedSubs.length; si++) {
      totalSubNodes += (cachedSubs[si].node_count || 0);
    }

    var stSubsSub = document.getElementById("settingsSubsSub");
    var stSubsVal = document.getElementById("settingsSubsVal");
    if (stSubsVal) stSubsVal.textContent = String(cachedSubs.length);
    if (stSubsSub) {
      stSubsSub.innerHTML = cachedSubs.length > 0
        ? (cachedSubs.length + " " + (cachedSubs.length === 1 ? "feed" : "feeds") + " &middot; " + totalSubNodes + " nodes &middot; Synced " + esc(d.last_sub_update || "Never"))
        : "Add remote provider URLs to manage server feeds";
    }
    var moreSubsLbl = document.getElementById("moreSubsBtnLabel");
    if (moreSubsLbl) moreSubsLbl.textContent = "Manage Subscriptions (" + cachedSubs.length + ")";

    var subMetaEl = document.getElementById("subMeta");
    if (subMetaEl) {
      if (cachedSubs.length > 0) {
        subMetaEl.innerHTML = "Subscriptions: " + cachedSubs.length + " (" + totalSubNodes + " nodes) | Last updated: " + esc(d.last_sub_update || "Never");
      } else {
        subMetaEl.innerHTML = "No subscriptions configured | Last updated: " + esc(d.last_sub_update || "Never");
      }
    }

    cachedNodes = nds;
    lastActiveNodeId = d.active_node || "";

    if (nodeFilterGroup !== "fastest" && nodeFilterGroup !== "all" && nodeFilterGroup !== "favorites" && nodeFilterGroup !== "custom") {
      var foundGrp = false;
      for (var fi = 0; fi < cachedSubs.length; fi++) {
        if (cachedSubs[fi].id === nodeFilterGroup) { foundGrp = true; break; }
      }
      if (!foundGrp) nodeFilterGroup = "fastest";
    }

    pruneBulkSelection();
    updateServerMoreCounts();
    renderNodeFilterStrip();
    renderNodes(cachedNodes, lastActiveNodeId);
    updateActiveNodeCard(actNode, cachedNodes.length, cachedSubs.length);
}

function refreshStatus() {
  req("GET", "/api/status", null, function (code, text) {
    if (code !== 200) { return; }
    try {
      applyStatusData(JSON.parse(text));
    } catch (e) { }
  });
}

function setNodeFilterGroup(groupKey) {
  nodeFilterGroup = groupKey || "fastest";
  selectedCountryCode = "";
  renderNodeFilterStrip();
  lastNodesSig = "";
  renderNodes(cachedNodes, lastActiveNodeId);
}

function selectCountryGroup(code) {
  selectedCountryCode = code || "";
  lastNodesSig = "";
  renderNodes(cachedNodes, lastActiveNodeId);
}

function toggleFavoriteNode(id, ev) {
  if (ev && ev.stopPropagation) ev.stopPropagation();
  req("POST", "/api/nodes", { action: "toggle_favorite", id: id }, function (code, text) {
    if (code === 200) {
      try {
        var res = JSON.parse(text);
        if (Array.isArray(res.nodes)) cachedNodes = res.nodes;
      } catch (e) { }
      lastNodesSig = "";
      renderNodeFilterStrip();
      renderNodes(cachedNodes, lastActiveNodeId);
    } else {
      showMsg("Favorite update failed.");
    }
  });
}

function renderNodeFilterStrip() {
  var box = document.getElementById("nodeFilterStrip");
  if (!box) return;
  var customCount = 0;
  var favCount = 0;
  var reachCount = 0;
  var subCounts = {};
  for (var i = 0; i < cachedNodes.length; i++) {
    var n = cachedNodes[i];
    if (n.favorite) favCount++;
    if (n.latency_ms > 0) reachCount++;
    if (n.sub_id) {
      subCounts[n.sub_id] = (subCounts[n.sub_id] || 0) + 1;
    } else {
      customCount++;
    }
  }
  var fastBadge = reachCount > 0 ? Math.min(10, reachCount) : Math.min(10, cachedNodes.length);
  var html = '<div class="filter-strip-track" role="tablist" aria-label="Server Source Filter">';
  html += '<button type="button" class="filter-chip-tab' + (nodeFilterGroup === "fastest" ? " active" : "") + '" onclick="setNodeFilterGroup(\'fastest\')"><span>Fastest 10</span><span class="filter-chip-cnt">' + fastBadge + '</span></button>';
  html += '<button type="button" class="filter-chip-tab' + (nodeFilterGroup === "all" ? " active" : "") + '" onclick="setNodeFilterGroup(\'all\')"><span>All</span><span class="filter-chip-cnt">' + cachedNodes.length + '</span></button>';
  html += '<button type="button" class="filter-chip-tab' + (nodeFilterGroup === "favorites" ? " active" : "") + '" onclick="setNodeFilterGroup(\'favorites\')"><span>&#9733; Favorites</span><span class="filter-chip-cnt">' + favCount + '</span></button>';
  html += '<button type="button" class="filter-chip-tab' + (nodeFilterGroup === "custom" ? " active" : "") + '" onclick="setNodeFilterGroup(\'custom\')"><span>Custom</span><span class="filter-chip-cnt">' + customCount + '</span></button>';
  for (var s = 0; s < cachedSubs.length; s++) {
    var sub = cachedSubs[s];
    var cnt = subCounts[sub.id] || 0;
    html += '<button type="button" class="filter-chip-tab' + (nodeFilterGroup === sub.id ? " active" : "") + '" onclick="setNodeFilterGroup(\'' + escAttr(sub.id) + '\')"><span>' + esc(sub.name || "Sub") + '</span><span class="filter-chip-cnt">' + cnt + '</span></button>';
  }
  html += '</div>';
  box.innerHTML = html;
}

function buildSubRowsHtml(subs, includeHwidNote, onEditFnName) {
  var html = "";
  for (var i = 0; i < subs.length; i++) {
    var s = subs[i];
    var enabled = (s.enabled !== false);
    var autoTxt = (s.auto_update_hours > 0) ? ("Every " + s.auto_update_hours + "h") : "Manual";
    var cnt = s.node_count || 0;
    var used = s.used_bytes || 0;
    var total = s.total_bytes || 0;
    var hasRatio = total > 0;
    var ratio = hasRatio ? Math.min(1, used / total) : 0;
    var quotaTone = ratio >= 0.9 ? "crit" : (ratio >= 0.75 ? "warn" : "ok");
    var idLabel = (s.client_identity === "incy") ? "INCY" : ((s.client_identity === "custom") ? "CUSTOM" : "HAPP");

    var succ = s.success_pulls || 0;
    var fail = s.failed_pulls || 0;
    var relPct = Math.round(((succ + 1) / (succ + fail + 2)) * 100);
    var relCls = relPct >= 80 ? "is-good" : (relPct >= 50 ? "is-warn" : "is-bad");
    var relLabel = (succ + fail > 0) ? (relPct + "% rel") : "New";

    var quotaHtml = "";
    if (used > 0 || s.expire_at) {
      var qLabel = hasRatio
        ? (formatTotalBytes(used) + " / " + formatTotalBytes(total))
        : (used > 0 ? (formatTotalBytes(used) + " used \u00b7 Unlimited") : "Unlimited quota");
      quotaHtml = '<div class="ns-sub-quota">' +
        '<div class="ns-sub-quota-top"><span>' + esc(qLabel) + '</span>' +
        (s.expire_at ? ('<span>Exp ' + esc(s.expire_at) + '</span>') : '') + '</div>' +
        (hasRatio ? ('<div class="ns-quota-track" aria-hidden="true"><div class="ns-quota-fill ' + quotaTone + '" style="width:' + Math.max(4, Math.round(ratio * 100)) + '%"></div></div>') : '') +
      '</div>';
    }

    html += '<div class="ns-sub-row' + (enabled ? '' : ' is-disabled') + '">' +
      '<div class="ns-sub-head">' +
        '<div class="ns-sub-title-col">' +
          '<div class="ns-sub-name-line"><b>' + esc(s.name || 'Subscription') + '</b>' +
            '<span class="ns-sub-id-tag">' + idLabel + '</span>' +
            '<span class="sub-rel-badge ' + relCls + '" title="Pull success: ' + succ + ', failed: ' + fail + '">' + relLabel + '</span>' +
            '<span class="ns-sub-meta">' + cnt + ' nodes &middot; ' + esc(autoTxt) + '</span>' +
          '</div>' +
          '<div class="ns-sub-url">' + esc(s.url) + '</div>' +
          quotaHtml +
          (s.announcement ? ('<div class="ns-sub-notice">' + esc(s.announcement) + '</div>') : '') +
          (s.last_error ? ('<div class="sub-err-note">Last error: ' + esc(s.last_error) + '</div>') : '') +
          '<div class="ns-sub-sync">Last sync: ' + esc(s.last_update || 'Never') + ((includeHwidNote && s.send_hwid) ? ' &middot; HWID sent' : '') + '</div>' +
        '</div>' +
        '<label class="switch" aria-label="Toggle ' + escAttr(s.name || 'Subscription') + '">' +
          '<input type="checkbox"' + (enabled ? ' checked' : '') + ' onchange="toggleSub(\'' + escAttr(s.id) + '\')">' +
          '<span class="slider"></span>' +
        '</label>' +
      '</div>' +
      '<div class="ns-sub-actions">' +
        '<button class="np-btn btn-blue btn-sm" type="button" onclick="fetchSub(\'' + escAttr(s.id) + '\')">Update</button>' +
        '<button class="np-btn btn-sm" type="button" onclick="' + onEditFnName + '(\'' + escAttr(s.id) + '\')">Edit</button>' +
        '<button class="np-btn btn-red btn-sm" type="button" onclick="deleteSub(\'' + escAttr(s.id) + '\')">Delete</button>' +
      '</div>' +
    '</div>';
  }
  return html;
}

function renderSubs(subs, lastUpd) {
  var sigParts = [];
  var totalNodes = 0;
  for (var k = 0; k < (subs || []).length; k++) {
    var sk = subs[k];
    totalNodes += (sk.node_count || 0);
    sigParts.push([
      sk.id, sk.name, sk.url, sk.enabled !== false, sk.node_count || 0,
      sk.auto_update_hours || 0, sk.last_update || "", sk.used_bytes || 0,
      sk.total_bytes || 0, sk.expire_at || "", sk.announcement || "",
      sk.client_identity || "", sk.send_hwid !== false,
      sk.success_pulls || 0, sk.failed_pulls || 0, sk.last_error || ""
    ].join("|"));
  }
  var sig = sigParts.join(";;");
  if (sig === lastSubsSig) return;
  lastSubsSig = sig;

  var box = document.getElementById("subList");
  if (box) {
    box.innerHTML = (subs && subs.length) ? buildSubRowsHtml(subs, false, "editSub") : "";
  }

  var pSummary = document.getElementById("settingsSubSummary");
  var pEmpty = document.getElementById("settingsSubEmpty");
  var pList = document.getElementById("settingsSubList");
  var pUpdBtn = document.getElementById("btnUpdateAllSubsPage");
  if (pSummary) {
    pSummary.innerHTML = (subs && subs.length)
      ? (subs.length + " " + (subs.length === 1 ? "feed" : "feeds") + " configured (" + totalNodes + " nodes) &middot; Last sync " + esc(lastUpd || "Never"))
      : "Supports standard, Base64, Happ (happ://crypt), and Incy (incy://crypt1) provider feeds.";
  }
  if (pUpdBtn) pUpdBtn.className = (subs && subs.length) ? "np-btn btn-blue btn-sm" : "np-btn btn-blue btn-sm hidden";
  if (pEmpty && pList) {
    if (!subs || !subs.length) {
      pEmpty.className = "notice-bar";
      pList.className = "ns-list hidden";
      pList.innerHTML = "";
    } else {
      pEmpty.className = "notice-bar hidden";
      pList.className = "ns-list";
      pList.innerHTML = buildSubRowsHtml(subs, true, "editSettingsSub");
    }
  }
}

function isNodeInvalidOrUnreachable(node) {
  var addr = String(node.address || "").trim();
  var port = Number(node.port) || 0;
  return (node.latency_ms < 0) || !addr || port <= 0 || port > 65535;
}

function getNodeDedupKey(node) {
  var proto = String(node.protocol || "").toLowerCase().trim();
  var addr = String(node.address || "").toLowerCase().trim();
  var port = Number(node.port) || 0;
  var ob = node.outbound || {};
  var stg = ob.settings || {};
  var ss = ob.streamSettings || {};
  var cred = "";
  if (stg.vnext && stg.vnext[0] && stg.vnext[0].users && stg.vnext[0].users[0]) {
    cred = stg.vnext[0].users[0].id || "";
  } else if (stg.servers && stg.servers[0]) {
    cred = stg.servers[0].password || "";
  } else if (ss.hysteriaSettings && ss.hysteriaSettings.auth) {
    cred = ss.hysteriaSettings.auth;
  } else if (stg.peers && stg.peers[0]) {
    cred = stg.peers[0].publicKey || "";
  }
  var netPath = "";
  if (ss.wsSettings && ss.wsSettings.path) netPath = ss.wsSettings.path;
  else if (ss.grpcSettings && ss.grpcSettings.serviceName) netPath = ss.grpcSettings.serviceName;
  else if (ss.realitySettings && ss.realitySettings.publicKey) netPath = ss.realitySettings.publicKey;
  return proto + "|" + addr + "|" + port + "|" + String(cred).trim() + "|" + String(netPath).trim();
}

function getUnreachableNodeIds(nodes) {
  var out = [];
  for (var i = 0; i < (nodes || []).length; i++) {
    if (isNodeInvalidOrUnreachable(nodes[i])) out.push(nodes[i].id);
  }
  return out;
}

function getDuplicateNodeIds(nodes, activeId) {
  var list = (nodes || []).slice(0);
  list.sort(function (a, b) {
    if (a.id === activeId && b.id !== activeId) return -1;
    if (b.id === activeId && a.id !== activeId) return 1;
    return 0;
  });
  var seen = {};
  var dups = [];
  for (var i = 0; i < list.length; i++) {
    var k = getNodeDedupKey(list[i]);
    if (seen[k]) dups.push(list[i].id);
    else seen[k] = true;
  }
  return dups;
}

function updateServerMoreCounts() {
  var invIds = getUnreachableNodeIds(cachedNodes);
  var dupIds = getDuplicateNodeIds(cachedNodes, lastActiveNodeId);
  var cntInv = document.getElementById("cntInvalidNodes");
  var cntDup = document.getElementById("cntDupNodes");
  var cntAll = document.getElementById("cntAllNodes");
  var btnInv = document.getElementById("btnDelInvalidNodes");
  var btnDup = document.getElementById("btnDelDupNodes");
  var btnAll = document.getElementById("btnDelAllNodes");
  if (cntInv) cntInv.textContent = String(invIds.length);
  if (cntDup) cntDup.textContent = String(dupIds.length);
  if (cntAll) cntAll.textContent = String(cachedNodes.length);
  if (btnInv) btnInv.disabled = (invIds.length === 0);
  if (btnDup) btnDup.disabled = (dupIds.length === 0);
  if (btnAll) btnAll.disabled = (cachedNodes.length === 0);
}

function setNodeSort(mode) {
  nodeSortBy = mode || "default";
  closeHeaderPopovers();
  var modes = ["default", "latency", "name", "protocol"];
  for (var i = 0; i < modes.length; i++) {
    var m = modes[i];
    var opt = document.getElementById("sortOpt-" + m);
    var dot = document.getElementById("sortDot-" + m);
    if (opt) opt.className = (m === nodeSortBy) ? "n-popover-item is-active" : "n-popover-item";
    if (dot) dot.className = (m === nodeSortBy) ? "n-popover-dot active" : "n-popover-dot";
  }
  lastNodesSig = "";
  renderNodes(cachedNodes, lastActiveNodeId);
}

function getFilteredSortedNodes() {
  var qEl = document.getElementById("nodeSearch");
  var q = qEl ? qEl.value.toLowerCase().trim() : "";
  var subNameMap = {};
  for (var si = 0; si < cachedSubs.length; si++) {
    subNameMap[cachedSubs[si].id] = cachedSubs[si].name;
  }

  var filtered = [];
  for (var fi = 0; fi < cachedNodes.length; fi++) {
    var fn = cachedNodes[fi];
    if (!q) {
      if (nodeFilterGroup === "custom" && fn.sub_id) continue;
      if (nodeFilterGroup === "favorites" && !fn.favorite) continue;
      if (nodeFilterGroup !== "fastest" && nodeFilterGroup !== "all" && nodeFilterGroup !== "favorites" && nodeFilterGroup !== "custom" && fn.sub_id !== nodeFilterGroup) continue;
      if (nodeFilterGroup === "all" && selectedCountryCode) {
        if (detectServerCountry(fn.name, fn.address).code !== selectedCountryCode) continue;
      }
    } else {
      var fSrc = fn.sub_id ? (subNameMap[fn.sub_id] || "sub") : (fn.group || "manual");
      var cInfo = detectServerCountry(fn.name, fn.address);
      var hay = ((fn.name || "") + " " + (fn.protocol || "") + " " + (fn.address || "") + " " + fSrc + " " + cInfo.name + " " + cInfo.code).toLowerCase();
      if (hay.indexOf(q) === -1) continue;
    }
    filtered.push(fn);
  }

  if (nodeFilterGroup === "fastest" && !q) {
    var reachable = [];
    for (var ri = 0; ri < filtered.length; ri++) {
      if ((filtered[ri].latency_ms || 0) > 0) reachable.push(filtered[ri]);
    }
    if (reachable.length > 0) {
      reachable.sort(function (a, b) {
        var d = (a.latency_ms || 0) - (b.latency_ms || 0);
        if (d !== 0) return d;
        var ta = (typeof a.protocol_tier === "number") ? a.protocol_tier : 6;
        var tb = (typeof b.protocol_tier === "number") ? b.protocol_tier : 6;
        if (ta !== tb) return ta - tb;
        return String(a.name || "").localeCompare(String(b.name || ""));
      });
      return reachable.slice(0, 10);
    }
    var ranked = filtered.slice(0);
    ranked.sort(function (a, b) {
      var ta = (typeof a.protocol_tier === "number") ? a.protocol_tier : 6;
      var tb = (typeof b.protocol_tier === "number") ? b.protocol_tier : 6;
      if (ta !== tb) return ta - tb;
      return String(a.name || "").localeCompare(String(b.name || ""));
    });
    return ranked.slice(0, 10);
  }

  if (nodeSortBy === "default") return filtered;
  var latRank = function (lat) {
    if (lat > 0) return lat;
    if (lat === 0) return 900000;
    return 999999;
  };
  filtered.sort(function (a, b) {
    if (nodeSortBy === "latency") {
      var diff = latRank(a.latency_ms || 0) - latRank(b.latency_ms || 0);
      if (diff !== 0) return diff;
      var ta = (typeof a.protocol_tier === "number") ? a.protocol_tier : 6;
      var tb = (typeof b.protocol_tier === "number") ? b.protocol_tier : 6;
      if (ta !== tb) return ta - tb;
      return String(a.name || "").localeCompare(String(b.name || ""));
    }
    if (nodeSortBy === "name") {
      return String(a.name || "").localeCompare(String(b.name || ""));
    }
    return String(a.protocol || "").localeCompare(String(b.protocol || "")) ||
      String(a.name || "").localeCompare(String(b.name || ""));
  });
  return filtered;
}

function pruneBulkSelection() {
  var validMap = {};
  for (var i = 0; i < cachedNodes.length; i++) {
    validMap[cachedNodes[i].id] = true;
  }
  for (var k in bulkSelectedMap) {
    if (bulkSelectedMap.hasOwnProperty(k) && !validMap[k]) {
      delete bulkSelectedMap[k];
    }
  }
}

function getBulkSelectedIds() {
  var ids = [];
  for (var k in bulkSelectedMap) {
    if (bulkSelectedMap.hasOwnProperty(k) && bulkSelectedMap[k]) ids.push(k);
  }
  return ids;
}

function toggleBulkMode(forceVal) {
  bulkMode = (typeof forceVal === "boolean") ? forceVal : !bulkMode;
  if (!bulkMode) bulkSelectedMap = {};
  var lbl = document.getElementById("bulkModeToggleLbl");
  var toggleBtn = document.getElementById("btnBulkModeToggle");
  if (lbl) lbl.textContent = bulkMode ? "Exit Multi-Select" : "Select Multiple";
  if (toggleBtn) toggleBtn.className = bulkMode ? "n-popover-item is-active" : "n-popover-item";
  lastNodesSig = "";
  renderNodes(cachedNodes, lastActiveNodeId);
}

function toggleBulkSelectNode(id) {
  if (bulkSelectedMap[id]) delete bulkSelectedMap[id];
  else bulkSelectedMap[id] = true;
  lastNodesSig = "";
  renderNodes(cachedNodes, lastActiveNodeId);
}

function toggleBulkSelectAll() {
  var filtered = getFilteredSortedNodes();
  var allSel = (filtered.length > 0);
  for (var i = 0; i < filtered.length; i++) {
    if (!bulkSelectedMap[filtered[i].id]) { allSel = false; break; }
  }
  if (allSel) {
    bulkSelectedMap = {};
  } else {
    for (var j = 0; j < filtered.length; j++) {
      bulkSelectedMap[filtered[j].id] = true;
    }
  }
  lastNodesSig = "";
  renderNodes(cachedNodes, lastActiveNodeId);
}

function updateBulkDockUI(filtered) {
  var dock = document.getElementById("bulkActionDock");
  if (!dock) return;
  if (!bulkMode) {
    dock.className = "m3-sticky-bar bulk-sticky-bar hidden";
    return;
  }
  dock.className = "m3-sticky-bar bulk-sticky-bar";
  var selIds = getBulkSelectedIds();
  var allSel = (filtered.length > 0);
  for (var i = 0; i < filtered.length; i++) {
    if (!bulkSelectedMap[filtered[i].id]) { allSel = false; break; }
  }
  var btnAll = document.getElementById("btnBulkAll");
  var btnPing = document.getElementById("btnBulkPing");
  var btnShare = document.getElementById("btnBulkShare");
  var btnDel = document.getElementById("btnBulkDelete");
  if (btnAll) btnAll.textContent = allSel ? "Clear" : ("All (" + filtered.length + ")");
  if (btnPing) {
    btnPing.textContent = "Ping (" + selIds.length + ")";
    btnPing.disabled = (selIds.length === 0);
  }
  if (btnShare) btnShare.disabled = (selIds.length === 0);
  if (btnDel) {
    btnDel.textContent = "Delete (" + selIds.length + ")";
    btnDel.disabled = (selIds.length === 0);
  }
}

function bulkPingSelected() {
  var ids = getBulkSelectedIds();
  if (!ids.length) return;
  pingAll(false, "url", ids);
}

function buildNodeShareUri(node) {
  var ob = node.outbound || {};
  var ss = ob.streamSettings || {};
  var stg = ob.settings || {};
  var proto = String(node.protocol || "").toLowerCase();
  var tag = encodeURIComponent(node.name || (node.address + ":" + node.port));

  if (proto === "vless") {
    var user = (stg.vnext && stg.vnext[0] && stg.vnext[0].users && stg.vnext[0].users[0]) ? stg.vnext[0].users[0] : {};
    var qs = ["encryption=" + encodeURIComponent(user.encryption || "none")];
    if (ss.network) qs.push("type=" + encodeURIComponent(ss.network));
    if (ss.security) qs.push("security=" + encodeURIComponent(ss.security));
    if (user.flow) qs.push("flow=" + encodeURIComponent(user.flow));
    if (ss.realitySettings) {
      if (ss.realitySettings.serverName) qs.push("sni=" + encodeURIComponent(ss.realitySettings.serverName));
      if (ss.realitySettings.publicKey) qs.push("pbk=" + encodeURIComponent(ss.realitySettings.publicKey));
      if (ss.realitySettings.shortId) qs.push("sid=" + encodeURIComponent(ss.realitySettings.shortId));
      if (ss.realitySettings.fingerprint) qs.push("fp=" + encodeURIComponent(ss.realitySettings.fingerprint));
    } else if (ss.tlsSettings) {
      if (ss.tlsSettings.serverName) qs.push("sni=" + encodeURIComponent(ss.tlsSettings.serverName));
      if (ss.tlsSettings.fingerprint) qs.push("fp=" + encodeURIComponent(ss.tlsSettings.fingerprint));
    }
    if (ss.grpcSettings && ss.grpcSettings.serviceName) qs.push("serviceName=" + encodeURIComponent(ss.grpcSettings.serviceName));
    if (ss.wsSettings && ss.wsSettings.path) qs.push("path=" + encodeURIComponent(ss.wsSettings.path));
    return "vless://" + encodeURIComponent(user.id || "uuid") + "@" + node.address + ":" + node.port + "?" + qs.join("&") + "#" + tag;
  }
  if (proto === "trojan") {
    var pwd = (stg.servers && stg.servers[0] && stg.servers[0].password) ? stg.servers[0].password : "";
    var tqs = [];
    if (ss.network) tqs.push("type=" + encodeURIComponent(ss.network));
    if (ss.security) tqs.push("security=" + encodeURIComponent(ss.security));
    if (ss.tlsSettings && ss.tlsSettings.serverName) tqs.push("sni=" + encodeURIComponent(ss.tlsSettings.serverName));
    if (ss.wsSettings && ss.wsSettings.path) tqs.push("path=" + encodeURIComponent(ss.wsSettings.path));
    return "trojan://" + encodeURIComponent(pwd) + "@" + node.address + ":" + node.port + (tqs.length ? ("?" + tqs.join("&")) : "") + "#" + tag;
  }
  if (proto === "hysteria2" || proto === "hy2") {
    var auth = (ss.hysteriaSettings && ss.hysteriaSettings.auth) || stg.password || "";
    var sni = (ss.tlsSettings && ss.tlsSettings.serverName) || node.address;
    return "hysteria2://" + encodeURIComponent(auth) + "@" + node.address + ":" + node.port + "/?sni=" + encodeURIComponent(sni) + "#" + tag;
  }
  return JSON.stringify(ob, null, 2);
}

function copyNodeShareUri(id) {
  for (var i = 0; i < cachedNodes.length; i++) {
    if (cachedNodes[i].id === id) {
      copyTextValue(buildNodeShareUri(cachedNodes[i]), "Copied " + cachedNodes[i].name + " URI to clipboard.");
      return;
    }
  }
}

function bulkShareSelected() {
  var selIds = getBulkSelectedIds();
  if (!selIds.length) return;
  var uris = [];
  for (var i = 0; i < cachedNodes.length; i++) {
    if (bulkSelectedMap[cachedNodes[i].id]) {
      uris.push(buildNodeShareUri(cachedNodes[i]));
    }
  }
  if (uris.length) {
    copyTextValue(uris.join("\n"), "Copied " + uris.length + " server URI" + (uris.length === 1 ? "" : "s") + " to clipboard.");
  }
}

function openPingSheet() {
  var modal = document.getElementById("pingSheetModal");
  var btn = document.getElementById("btnPingSheetOpen");
  if (modal) modal.className = "modal-bg sheet-backdrop";
  if (btn) btn.className = "hdr-ico-btn active";
}

function closePingSheet() {
  var modal = document.getElementById("pingSheetModal");
  var btn = document.getElementById("btnPingSheetOpen");
  if (modal) modal.className = "modal-bg sheet-backdrop hidden";
  if (btn) btn.className = "hdr-ico-btn";
}

function openConfirmDeleteNodes(kind) {
  var ids = [];
  if (kind === "unreachable") ids = getUnreachableNodeIds(cachedNodes);
  else if (kind === "duplicates") ids = getDuplicateNodeIds(cachedNodes, lastActiveNodeId);
  else if (kind === "selected") ids = getBulkSelectedIds();
  else {
    for (var i = 0; i < cachedNodes.length; i++) ids.push(cachedNodes[i].id);
  }
  if (!ids.length) return;
  confirmDeleteState = { kind: kind, ids: ids };

  var titleEl = document.getElementById("confirmDeleteNodesTitle");
  var descEl = document.getElementById("confirmDeleteNodesDesc");
  var btnEl = document.getElementById("btnConfirmDeleteNodes");
  var plural = (ids.length === 1 ? "server" : "servers");
  var title = "";
  var desc = "";
  if (kind === "unreachable") {
    title = "Delete " + ids.length + " invalid or unreachable " + plural + "?";
    desc = "Removes timed-out nodes and entries with invalid host or port.";
  } else if (kind === "duplicates") {
    title = "Remove " + ids.length + " duplicate " + plural + "?";
    desc = "Keeps your active or earliest copy of each server and deletes identical clones.";
  } else if (kind === "selected") {
    title = "Delete " + ids.length + " selected " + plural + "?";
    desc = "Permanently removes the selected servers from your list.";
  } else {
    title = "Delete all " + ids.length + " " + plural + "?";
    desc = "Clears your entire server list. Subscription links remain untouched.";
  }
  if (lastActiveNodeId && ids.indexOf(lastActiveNodeId) !== -1) {
    desc += " Your active connection will be disconnected.";
  }
  if (titleEl) titleEl.textContent = title;
  if (descEl) descEl.textContent = desc;
  if (btnEl) btnEl.textContent = (kind === "all") ? ("Delete All (" + ids.length + ")") : ("Confirm Delete (" + ids.length + ")");

  var modal = document.getElementById("confirmDeleteNodesModal");
  if (modal) modal.className = "modal-bg sheet-backdrop";
}

function closeConfirmDeleteNodes() {
  confirmDeleteState = null;
  var modal = document.getElementById("confirmDeleteNodesModal");
  if (modal) modal.className = "modal-bg sheet-backdrop hidden";
}

function confirmBulkDeleteNodes() {
  if (!confirmDeleteState || !confirmDeleteState.ids || !confirmDeleteState.ids.length) {
    closeConfirmDeleteNodes();
    return;
  }
  var st = confirmDeleteState;
  closeConfirmDeleteNodes();
  req("POST", "/api/nodes", { action: "bulk_delete", ids: st.ids }, function (code, text) {
    if (code === 200) {
      if (st.kind === "selected") {
        bulkMode = false;
        bulkSelectedMap = {};
      }
      var lbl = (st.kind === "all") ? ("Deleted all " + st.ids.length + " servers.") : ("Removed " + st.ids.length + " server" + (st.ids.length === 1 ? "" : "s") + ".");
      showMsg(lbl);
      refreshStatus();
    } else {
      showMsg("Delete error: " + text);
    }
  });
}

function toggleNodeMenu(id, ev) {
  if (ev && ev.stopPropagation) ev.stopPropagation();
  var addP = document.getElementById("nodeAddPopover");
  var moreP = document.getElementById("nodeMorePopover");
  if (addP) addP.className = "n-popover hidden";
  if (moreP) moreP.className = "n-popover n-popover-wide hidden";
  openNodeMenuId = (openNodeMenuId === id) ? "" : id;
  lastNodesSig = "";
  renderNodes(cachedNodes, lastActiveNodeId);
}

var COUNTRY_META = {
  US: { flag: "\uD83C\uDDFA\uD83C\uDDF8", name: "United States" },
  DE: { flag: "\uD83C\uDDE9\uD83C\uDDEA", name: "Germany" },
  NL: { flag: "\uD83C\uDDF3\uD83C\uDDF1", name: "Netherlands" },
  GB: { flag: "\uD83C\uDDEC\uD83C\uDDE7", name: "United Kingdom" },
  UK: { flag: "\uD83C\uDDEC\uD83C\uDDE7", name: "United Kingdom", iso: "GB" },
  SG: { flag: "\uD83C\uDDF8\uD83C\uDDEC", name: "Singapore" },
  JP: { flag: "\uD83C\uDDEF\uD83C\uDDF5", name: "Japan" },
  FR: { flag: "\uD83C\uDDEB\uD83C\uDDF7", name: "France" },
  CH: { flag: "\uD83C\uDDE8\uD83C\uDDED", name: "Switzerland" },
  SE: { flag: "\uD83C\uDDF8\uD83C\uDDEA", name: "Sweden" },
  FI: { flag: "\uD83C\uDDEB\uD83C\uDDEE", name: "Finland" },
  TR: { flag: "\uD83C\uDDF9\uD83C\uDDF7", name: "Turkey" },
  AE: { flag: "\uD83C\uDDE6\uD83C\uDDEA", name: "UAE" },
  IR: { flag: "\uD83C\uDDEE\uD83C\uDDF7", name: "Iran" },
  CA: { flag: "\uD83C\uDDE8\uD83C\uDDE6", name: "Canada" },
  AU: { flag: "\uD83C\uDDE6\uD83C\uDDFA", name: "Australia" },
  KR: { flag: "\uD83C\uDDF0\uD83C\uDDF7", name: "South Korea" },
  HK: { flag: "\uD83C\uDDED\uD83C\uDDF0", name: "Hong Kong" },
  TW: { flag: "\uD83C\uDDF9\uD83C\uDDFC", name: "Taiwan" },
  IN: { flag: "\uD83C\uDDEE\uD83C\uDDF3", name: "India" },
  PL: { flag: "\uD83C\uDDF5\uD83C\uDDF1", name: "Poland" },
  AT: { flag: "\uD83C\uDDE6\uD83C\uDDF9", name: "Austria" },
  IT: { flag: "\uD83C\uDDEE\uD83C\uDDF9", name: "Italy" },
  ES: { flag: "\uD83C\uDDEA\uD83C\uDDF8", name: "Spain" },
  RU: { flag: "\uD83C\uDDF7\uD83C\uDDFA", name: "Russia" },
  PK: { flag: "\uD83C\uDDF5\uD83C\uDDF0", name: "Pakistan" },
  BR: { flag: "\uD83C\uDDE7\uD83C\uDDF7", name: "Brazil" },
  NO: { flag: "\uD83C\uDDF3\uD83C\uDDF4", name: "Norway" },
  IE: { flag: "\uD83C\uDDEE\uD83C\uDDEA", name: "Ireland" },
  RO: { flag: "\uD83C\uDDF7\uD83C\uDDF4", name: "Romania" },
  CZ: { flag: "\uD83C\uDDE8\uD83C\uDDFF", name: "Czechia" },
  UA: { flag: "\uD83C\uDDFA\uD83C\uDDE6", name: "Ukraine" }
};

var COUNTRY_KEYWORDS = [
  [/\b(usa|united states|america|phoenix|dallas|new york|los angeles|san jose|seattle|miami|ashburn|chicago|atlanta|silicon|virginia|oregon|texas|california|us\d+)\b/i, "US"],
  [/\b(germany|frankfurt|berlin|munich|falkenstein|nuremberg|hetzner|de\d+)\b/i, "DE"],
  [/\b(netherlands|holland|amsterdam|rotterdam|nl\d+)\b/i, "NL"],
  [/\b(united kingdom|britain|england|london|manchester|uk\d+|gb\d+)\b/i, "GB"],
  [/\b(singapore|sgp|sg\d+)\b/i, "SG"],
  [/\b(japan|tokyo|osaka|jp\d+)\b/i, "JP"],
  [/\b(france|paris|marseille|fr\d+)\b/i, "FR"],
  [/\b(switzerland|zurich|geneva|ch\d+)\b/i, "CH"],
  [/\b(sweden|stockholm|se\d+)\b/i, "SE"],
  [/\b(finland|helsinki|fi\d+)\b/i, "FI"],
  [/\b(turkey|turkiye|istanbul|ankara|tr\d+)\b/i, "TR"],
  [/\b(uae|dubai|abu dhabi|emirates|ae\d+)\b/i, "AE"],
  [/\b(iran|tehran|ir\d+)\b/i, "IR"],
  [/\b(canada|toronto|montreal|vancouver|ca\d+)\b/i, "CA"],
  [/\b(australia|sydney|melbourne|au\d+)\b/i, "AU"],
  [/\b(korea|seoul|kr\d+)\b/i, "KR"],
  [/\b(hong kong|hongkong|hk\d+)\b/i, "HK"],
  [/\b(taiwan|taipei|tw\d+)\b/i, "TW"],
  [/\b(india|mumbai|delhi|bangalore|in\d+)\b/i, "IN"],
  [/\b(poland|warsaw|pl\d+)\b/i, "PL"],
  [/\b(austria|vienna|at\d+)\b/i, "AT"],
  [/\b(italy|milan|rome|it\d+)\b/i, "IT"],
  [/\b(spain|madrid|barcelona|es\d+)\b/i, "ES"],
  [/\b(russia|moscow|spb|ru\d+)\b/i, "RU"],
  [/\b(pakistan|karachi|lahore|islamabad|pk\d+)\b/i, "PK"],
  [/\b(brazil|sao paulo|br\d+)\b/i, "BR"],
  [/\b(norway|oslo|no\d+)\b/i, "NO"],
  [/\b(ireland|dublin|ie\d+)\b/i, "IE"],
  [/\b(romania|bucharest|ro\d+)\b/i, "RO"],
  [/\b(czech|prague|cz\d+)\b/i, "CZ"],
  [/\b(ukraine|kyiv|ua\d+)\b/i, "UA"]
];

function detectServerCountry(name, address) {
  var raw = String(name || "");
  var combined = raw + " " + String(address || "");
  // 1. Check Unicode Regional Indicator flag emoji pair (U+1F1E6..U+1F1FF)
  for (var i = 0; i < raw.length - 3; i++) {
    var hi1 = raw.charCodeAt(i), lo1 = raw.charCodeAt(i + 1);
    var hi2 = raw.charCodeAt(i + 2), lo2 = raw.charCodeAt(i + 3);
    if (hi1 === 0xD83C && lo1 >= 0xDDE6 && lo1 <= 0xDDFF && hi2 === 0xD83C && lo2 >= 0xDDE6 && lo2 <= 0xDDFF) {
      var c1 = String.fromCharCode(65 + (lo1 - 0xDDE6));
      var c2 = String.fromCharCode(65 + (lo2 - 0xDDE6));
      var iso = c1 + c2;
      var meta = COUNTRY_META[iso];
      return {
        flag: raw.substr(i, 4),
        code: (meta && meta.iso) ? meta.iso : iso,
        name: meta ? meta.name : iso
      };
    }
  }
  // 2. Match explicit uppercase 2-letter country code token
  var m2 = /\b([A-Z]{2})\b/.exec(raw);
  if (m2 && COUNTRY_META[m2[1]]) {
    var cm = COUNTRY_META[m2[1]];
    return { flag: cm.flag, code: cm.iso || m2[1], name: cm.name };
  }
  // 3. Match unambiguous country/city keywords or numbered codes in name or hostname
  for (var k = 0; k < COUNTRY_KEYWORDS.length; k++) {
    if (COUNTRY_KEYWORDS[k][0].test(combined)) {
      var cc = COUNTRY_KEYWORDS[k][1];
      var km = COUNTRY_META[cc];
      return { flag: km ? km.flag : "", code: cc, name: km ? km.name : cc };
    }
  }
  // 4. Global / unmatched fallback
  return { flag: "\uD83C\uDF10", code: "XX", name: "Other / Global" };
}
window.detectServerCountry = detectServerCountry;

function nodeCountryCode(name, address) {
  return detectServerCountry(name, address).code;
}

function getNodeTransportLabel(node) {
  var ob = node.outbound || {};
  var ss = ob.streamSettings || {};
  var sec = ss.security;
  var net = ss.network;
  var parts = [String(node.protocol || "").toUpperCase()];
  if (sec && sec !== "none") parts.push(String(sec).toUpperCase());
  else if (net && net !== "tcp") parts.push(String(net).toUpperCase());
  return parts.join("+");
}

function openNodeErrorSheet(id) {
  var node = null;
  for (var i = 0; i < cachedNodes.length; i++) {
    if (cachedNodes[i].id === id) { node = cachedNodes[i]; break; }
  }
  if (!node) return;
  errorSheetNodeId = node.id;
  var tEl = document.getElementById("nodeErrorTitle");
  var sEl = document.getElementById("nodeErrorSub");
  var dEl = document.getElementById("nodeErrorDetail");
  if (tEl) tEl.textContent = node.name || "Connection Failed";
  if (sEl) sEl.textContent = getNodeTransportLabel(node) + " \u00b7 " + (node.address || "") + ":" + (node.port || 0);
  if (dEl) dEl.textContent = node.last_error || "Timeout or unreachable during last latency check. Tap Retest Now to probe again.";
  var modal = document.getElementById("nodeErrorModal");
  if (modal) modal.className = "modal-bg sheet-backdrop";
}

function closeNodeErrorSheet() {
  errorSheetNodeId = "";
  var modal = document.getElementById("nodeErrorModal");
  if (modal) modal.className = "modal-bg sheet-backdrop hidden";
}

function retestErrorNode() {
  var id = errorSheetNodeId;
  closeNodeErrorSheet();
  if (id) pingOne(id, "url");
}

function editErrorNode() {
  var id = errorSheetNodeId;
  closeNodeErrorSheet();
  if (id) openEditNode(id);
}

function buildCountryGroupsList(nodes) {
  var groupsMap = {};
  var order = [];
  for (var i = 0; i < (nodes || []).length; i++) {
    var n = nodes[i];
    var c = detectServerCountry(n.name, n.address);
    var key = c.code || "XX";
    if (!groupsMap[key]) {
      groupsMap[key] = {
        code: key,
        flag: c.flag || "\uD83C\uDF10",
        name: c.name || "Other / Global",
        count: 0,
        bestMs: 0
      };
      order.push(groupsMap[key]);
    }
    var g = groupsMap[key];
    g.count++;
    if (n.latency_ms > 0 && (g.bestMs === 0 || n.latency_ms < g.bestMs)) {
      g.bestMs = n.latency_ms;
    }
  }
  order.sort(function (a, b) {
    if (a.bestMs > 0 && b.bestMs === 0) return -1;
    if (a.bestMs === 0 && b.bestMs > 0) return 1;
    if (a.bestMs > 0 && b.bestMs > 0 && a.bestMs !== b.bestMs) return a.bestMs - b.bestMs;
    if (a.count !== b.count) return b.count - a.count;
    return String(a.name).localeCompare(String(b.name));
  });
  return order;
}

function renderNodes(nodes, activeId) {
  var box = document.getElementById("nodeList");
  if (!box) return;
  var qEl = document.getElementById("nodeSearch");
  var q = qEl ? qEl.value.toLowerCase().trim() : "";

  var subNameMap = {};
  for (var si = 0; si < cachedSubs.length; si++) {
    subNameMap[cachedSubs[si].id] = cachedSubs[si].name;
  }

  var bulkSig = bulkMode ? ("1:" + getBulkSelectedIds().join(",")) : "0";
  var nSigParts = [activeId || "", q, nodeFilterGroup, selectedCountryCode, nodeSortBy, openNodeMenuId, bulkSig];
  for (var m = 0; m < (nodes || []).length; m++) {
    var nm = nodes[m];
    nSigParts.push([
      nm.id, nm.name, nm.protocol, nm.address, nm.port,
      nm.latency_ms, nm.ping_kind || "", nm.speed_mbps || 0,
      nm.sub_id || "", nm.group || "", nm.last_error || "",
      nm.favorite ? "1" : "0", nm.protocol_tier || 0,
      nm.full_config ? "1" : "0"
    ].join("|"));
  }
  var nSig = nSigParts.join(";;");
  if (nSig === lastNodesSig) return;
  lastNodesSig = nSig;

  var cntLbl = document.getElementById("nodeListCountLabel");
  var actRight = document.getElementById("nodeListActionRight");

  if (!nodes || !nodes.length) {
    updateBulkDockUI([]);
    if (cntLbl) cntLbl.textContent = "NODES (0)";
    box.innerHTML = '<div class="notice-bar">No servers imported yet. Tap + above to create or import a server.</div>';
    return;
  }

  // Country folder grid when "All" is selected without an active country drill-down or search query
  if (nodeFilterGroup === "all" && !selectedCountryCode && !q && !bulkMode) {
    var groups = buildCountryGroupsList(nodes);
    updateBulkDockUI([]);
    if (cntLbl) cntLbl.textContent = "COUNTRIES (" + groups.length + ")";
    if (actRight) actRight.innerHTML = "Tap a country to browse servers";
    var gHtml = '<div class="country-grid">';
    for (var gi = 0; gi < groups.length; gi++) {
      var cg = groups[gi];
      var pingCls = cg.bestMs > 0 ? (cg.bestMs < 250 ? "good" : (cg.bestMs < 600 ? "mid" : "bad")) : "";
      var pingTxt = cg.bestMs > 0 ? (cg.bestMs + " ms") : "-- ms";
      gHtml += '<button type="button" class="country-card" onclick="selectCountryGroup(\'' + escAttr(cg.code) + '\')">' +
        '<div class="country-card-top">' +
          '<span class="country-flag">' + cg.flag + '</span>' +
          '<span class="country-ping-pill ' + pingCls + '">' + pingTxt + '</span>' +
        '</div>' +
        '<div class="country-name">' + esc(cg.name) + '</div>' +
        '<div class="country-meta">' + cg.count + ' server' + (cg.count === 1 ? '' : 's') + '</div>' +
      '</button>';
    }
    gHtml += '</div>';
    box.innerHTML = gHtml;
    return;
  }

  var filtered = getFilteredSortedNodes();
  updateBulkDockUI(filtered);

  if (cntLbl) {
    var selIds = getBulkSelectedIds();
    cntLbl.textContent = bulkMode
      ? ("SELECTED (" + selIds.length + " / " + filtered.length + ")")
      : (nodeFilterGroup === "fastest" && !q ? ("FASTEST (" + filtered.length + ")") : ("NODES (" + filtered.length + ")"));
  }
  if (actRight) {
    var sortNames = { "default": "Default order", "latency": "Fastest first", "name": "Name (A\u2013Z)", "protocol": "Protocol" };
    if (bulkMode) {
      actRight.innerHTML = '<button type="button" class="sort-reset-btn" onclick="toggleBulkMode(false)"><span>Done Selecting</span><span aria-hidden="true">&times;</span></button>';
    } else if (nodeSortBy !== "default") {
      actRight.innerHTML = '<button type="button" class="sort-reset-btn" onclick="setNodeSort(\'default\')" title="Reset sort order"><span>' + esc(sortNames[nodeSortBy] || nodeSortBy) + '</span><span aria-hidden="true">&times;</span></button>';
    } else {
      actRight.innerHTML = 'Tap node to switch &middot; Tap ms to test';
    }
  }

  if (!filtered.length) {
    var emptyPrefix = "";
    if (nodeFilterGroup === "all" && selectedCountryCode && !q) {
      emptyPrefix = '<div class="country-back-bar"><button class="country-back-btn" type="button" onclick="selectCountryGroup(\'\')">&larr; All Countries</button></div>';
    }
    box.innerHTML = emptyPrefix + '<div class="notice-bar">' + (q ? ('No servers match "' + esc(q) + '".') : (nodeFilterGroup === "favorites" ? 'No favorite servers yet. Tap &#9734; on any server to pin it here.' : 'No servers in this group.')) + '</div>';
    return;
  }

  var html = "";
  if (nodeFilterGroup === "all" && selectedCountryCode && !q) {
    var cMeta = COUNTRY_META[selectedCountryCode] || { flag: "\uD83C\uDF10", name: "Other / Global" };
    html += '<div class="country-back-bar">' +
      '<button class="country-back-btn" type="button" onclick="selectCountryGroup(\'\')">&larr; All Countries &middot; ' + cMeta.flag + ' ' + esc(cMeta.name) + '</button>' +
      '<span class="node-meta-mono">' + filtered.length + ' server' + (filtered.length === 1 ? '' : 's') + '</span>' +
    '</div>';
  } else if (nodeFilterGroup === "fastest" && !q) {
    var anyTimed = false;
    for (var ti = 0; ti < filtered.length; ti++) {
      if ((filtered[ti].latency_ms || 0) > 0) { anyTimed = true; break; }
    }
    if (!anyTimed) {
      html += '<div class="fastest-prompt-banner">' +
        '<span>Run latency test to rank fastest servers</span>' +
        '<button class="np-btn btn-amber btn-sm" type="button" onclick="pingAll(\'url\')">Ping All</button>' +
      '</div>';
    }
  }

  for (var i = 0; i < filtered.length; i++) {
    var n = filtered[i];
    var sel = (n.id === activeId);
    var isBulkChecked = !!bulkSelectedMap[n.id];
    var cInfo = detectServerCountry(n.name, n.address);
    var transportLbl = getNodeTransportLabel(n);
    var srcLbl = n.sub_id ? (subNameMap[n.sub_id] || "") : (n.group || "");
    var menuOpen = (openNodeMenuId === n.id);
    var pKind = (n.ping_kind === "tcp") ? "tcp" : "url";
    var hasErr = (n.latency_ms < 0) || !!n.last_error;

    var latCls = "ping-inline-btn lat-idle";
    var latInner = "-- ms";
    var latClick = 'pingOne(\'' + escAttr(n.id) + '\', \'url\')';
    var latTitle = pKind === "tcp" ? "TCP handshake ping (tap for URL delay)" : "Real URL delay test (tap to re-test)";
    if (n.latency_ms > 0) {
      latCls = "ping-inline-btn " + (n.latency_ms < 250 ? "lat-ok" : "lat-slow");
      latInner = n.latency_ms + ' ms<span class="ping-kind-sup">' + (pKind === "tcp" ? "T" : "U") + '</span>';
    } else if (n.latency_ms < 0) {
      latCls = "ping-inline-btn lat-err";
      latInner = "ERR";
      latClick = 'openNodeErrorSheet(\'' + escAttr(n.id) + '\')';
      latTitle = "Tap to inspect connection error details";
    }

    var spdHtml = (typeof n.speed_mbps === "number" && n.speed_mbps > 0)
      ? ('<span class="node-speed-tag"> &middot; ' + n.speed_mbps.toFixed(1) + ' Mbps</span>')
      : "";

    var leadHtml = bulkMode
      ? ('<span class="picker-check' + (isBulkChecked ? ' checked' : '') + '" aria-hidden="true">' +
          (isBulkChecked ? '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3"><polyline points="20 6 9 17 4 12"/></svg>' : '') +
        '</span>')
      : ('<div class="node-lead-dot" aria-hidden="true">' +
          (cInfo.flag ? ('<span class="node-flag">' + cInfo.flag + '</span><span class="node-cc-sub">' + esc(cInfo.code) + '</span>') : esc(cInfo.code)) +
        '</div>');

    var rowClick = bulkMode
      ? ('toggleBulkSelectNode(\'' + escAttr(n.id) + '\')')
      : ('if(' + (!sel ? 'true' : 'false') + ')nodeAct(\'select\',\'' + escAttr(n.id) + '\')');

    var addrLine = (cInfo.name ? (esc(cInfo.name) + ' &middot; ') : '') + esc(n.address || "") + ':' + (n.port || 0);
    var srcSuffix = srcLbl ? (' &middot; ' + esc(srcLbl)) : '';

    html += '<div class="ns-node-row clickable' + (bulkMode ? (isBulkChecked ? ' selected' : '') : (sel ? ' selected' : '')) + '" onclick="' + rowClick + '">' +
      leadHtml +
      '<div class="node-info">' +
        '<div class="node-head"><b>' + esc(n.name) + '</b>' +
        (sel ? '<span class="node-status-tag"><span class="node-status-dot"></span>Active</span>' : '') +
        (n.full_config ? '<span class="node-badge-json" title="Provider full Xray JSON profile">JSON</span>' : '') +
        '</div>' +
        '<div class="node-country-line">' + addrLine + '</div>' +
        '<div class="node-meta-line"><span class="node-proto-lbl">' + esc(transportLbl) + '</span><span>' + srcSuffix + '</span>' + spdHtml + '</div>' +
      '</div>' +
      '<div class="node-right-actions" onclick="event.stopPropagation()">' +
        (!bulkMode ? ('<button type="button" class="node-fav-btn' + (n.favorite ? ' is-fav' : '') + '" title="Toggle favorite" aria-label="Favorite ' + escAttr(n.name) + '" onclick="toggleFavoriteNode(\'' + escAttr(n.id) + '\', event)">' + (n.favorite ? '&#9733;' : '&#9734;') + '</button>') : '') +
        '<button type="button" class="' + latCls + '" title="' + escAttr(latTitle) + '" onclick="' + latClick + '">' + latInner + '</button>' +
        (!bulkMode ? (
          '<div class="menu-anchor">' +
            '<button type="button" class="node-more-btn" aria-label="Options" onclick="toggleNodeMenu(\'' + escAttr(n.id) + '\', event)">' +
              '<svg width="17" height="17" viewBox="0 0 24 24" fill="currentColor"><circle cx="12" cy="5" r="2"/><circle cx="12" cy="12" r="2"/><circle cx="12" cy="19" r="2"/></svg>' +
            '</button>' +
            (menuOpen ? (
              '<div class="n-popover">' +
                (!sel ? '<button class="n-popover-item" type="button" onclick="closeHeaderPopovers(); nodeAct(\'select\',\'' + escAttr(n.id) + '\')">Connect</button>' : '') +
                '<button class="n-popover-item" type="button" onclick="closeHeaderPopovers(); pingOne(\'' + escAttr(n.id) + '\', \'url\')">URL Delay Ping</button>' +
                '<button class="n-popover-item" type="button" onclick="closeHeaderPopovers(); pingOne(\'' + escAttr(n.id) + '\', \'tcp\')">TCP Handshake Ping</button>' +
                '<button class="n-popover-item" type="button" onclick="closeHeaderPopovers(); speedTestOne(\'' + escAttr(n.id) + '\')">Speed Test</button>' +
                (hasErr ? '<button class="n-popover-item" type="button" onclick="closeHeaderPopovers(); openNodeErrorSheet(\'' + escAttr(n.id) + '\')">View Error Details</button>' : '') +
                '<button class="n-popover-item" type="button" onclick="closeHeaderPopovers(); copyNodeShareUri(\'' + escAttr(n.id) + '\')">Copy Share URI</button>' +
                '<button class="n-popover-item" type="button" onclick="closeHeaderPopovers(); openNodeQrModal(\'' + escAttr(n.id) + '\')">Share QR Code</button>' +
                '<button class="n-popover-item" type="button" onclick="closeHeaderPopovers(); openEditNode(\'' + escAttr(n.id) + '\')">Edit</button>' +
                '<div class="n-popover-sep"></div>' +
                '<button class="n-popover-item danger" type="button" onclick="closeHeaderPopovers(); nodeAct(\'delete\',\'' + escAttr(n.id) + '\')">Delete</button>' +
              '</div>'
            ) : '') +
          '</div>'
        ) : '') +
      '</div>' +
    '</div>';
  }
  box.innerHTML = html;
}

function ctrl(action) {
  showMsg("Executing " + action + "...");
  req("POST", "/api/control", { action: action }, function (code, text) {
    if (code === 200) { showMsg("Action " + action + " completed."); }
    else { showMsg("Error: " + text); }
    refreshStatus();
  });
}

function setMode(mode) {
  currentProxyMode = mode;
  showMsg("Switching to " + mode.toUpperCase() + " mode and restarting engine...");
  req("POST", "/api/mode", { proxy_mode: mode }, function (code, text) {
    if (code === 200) {
      showMsg("Active mode: " + mode.toUpperCase() + " (service restarted)");
    } else {
      showMsg("Mode update failed: " + text);
    }
    setTimeout(refreshStatus, 300);
  });
}

function resetSubForm() {
  var idEl = document.getElementById("subEditId");
  if (idEl) idEl.value = "";
  var nameEl = document.getElementById("subNameInput");
  if (nameEl) nameEl.value = "";
  var urlEl = document.getElementById("subUrlInput");
  if (urlEl) urlEl.value = "";
  var hrsEl = document.getElementById("subAutoSel");
  if (hrsEl) hrsEl.value = "0";
  var insEl = document.getElementById("subInsecureChk");
  if (insEl) insEl.checked = false;
  var titleEl = document.getElementById("subFormTitle");
  if (titleEl) titleEl.innerHTML = "Add Subscription";
  var btnFetch = document.getElementById("btnSaveSubFetch");
  if (btnFetch) btnFetch.innerHTML = "Add &amp; Fetch";
  var btnSave = document.getElementById("btnSaveSubOnly");
  if (btnSave) btnSave.innerHTML = "Save";
  var btnCancel = document.getElementById("btnCancelSubEdit");
  if (btnCancel) btnCancel.className = "np-btn btn-sm hidden";
}

function editSub(id) {
  var s = null;
  for (var i = 0; i < cachedSubs.length; i++) {
    if (cachedSubs[i].id === id) { s = cachedSubs[i]; break; }
  }
  if (!s) return;
  openNodeSubPanel("subsPanel");
  document.getElementById("subEditId").value = s.id;
  document.getElementById("subNameInput").value = s.name || "";
  document.getElementById("subUrlInput").value = s.url || "";
  document.getElementById("subAutoSel").value = String(s.auto_update_hours || 0);
  document.getElementById("subInsecureChk").checked = !!s.insecure;
  var titleEl = document.getElementById("subFormTitle");
  if (titleEl) titleEl.innerHTML = "Edit Subscription";
  var btnFetch = document.getElementById("btnSaveSubFetch");
  if (btnFetch) btnFetch.innerHTML = "Save &amp; Fetch";
  var btnSave = document.getElementById("btnSaveSubOnly");
  if (btnSave) btnSave.innerHTML = "Save Changes";
  var btnCancel = document.getElementById("btnCancelSubEdit");
  if (btnCancel) btnCancel.className = "np-btn btn-sm";
}

function saveSub(fetchNow) {
  var editId = document.getElementById("subEditId") ? document.getElementById("subEditId").value : "";
  var nameVal = document.getElementById("subNameInput") ? document.getElementById("subNameInput").value.trim() : "";
  var u = document.getElementById("subUrlInput").value.trim();
  if (!u) {
    showMsg("Enter a subscription URL first.");
    return;
  }
  var hrs = parseInt(document.getElementById("subAutoSel").value, 10) || 0;
  var insecure = document.getElementById("subInsecureChk").checked;
  if (fetchNow) { showMsg("Fetching subscription over direct WAN..."); }
  var payload = {
    action: editId ? "edit" : "add",
    id: editId,
    name: nameVal,
    url: u,
    sub_url: u,
    auto_update_hours: hrs,
    insecure: insecure,
    sub_insecure: insecure,
    fetch_now: !!fetchNow
  };
  req("POST", "/api/sub", payload, function (code, text) {
    if (code === 200) {
      var res = JSON.parse(text);
      showMsg(fetchNow ? ("Imported " + res.imported + " subscription nodes.") : (editId ? "Subscription updated." : "Subscription added."));
      resetSubForm();
      refreshStatus();
    } else {
      var err = {};
      try { err = JSON.parse(text); } catch (e) { }
      if (err.id && document.getElementById("subEditId")) {
        document.getElementById("subEditId").value = err.id;
        var tEl = document.getElementById("subFormTitle");
        if (tEl) tEl.innerHTML = "Edit Subscription";
        var bF = document.getElementById("btnSaveSubFetch");
        if (bF) bF.innerHTML = "Save &amp; Fetch";
        var bC = document.getElementById("btnCancelSubEdit");
        if (bC) bC.className = "np-btn btn-sm";
      }
      showMsg("Sub error: " + (err.error || text));
      refreshStatus();
    }
  });
}

function resetSettingsSubForm() {
  if (document.getElementById("settingsSubEditId")) document.getElementById("settingsSubEditId").value = "";
  if (document.getElementById("settingsSubNameInput")) document.getElementById("settingsSubNameInput").value = "";
  if (document.getElementById("settingsSubUrlInput")) document.getElementById("settingsSubUrlInput").value = "";
  if (document.getElementById("settingsSubAutoSel")) document.getElementById("settingsSubAutoSel").value = "0";
  if (document.getElementById("settingsSubIdentitySel")) document.getElementById("settingsSubIdentitySel").value = "happ";
  if (document.getElementById("settingsSubUserAgentInput")) document.getElementById("settingsSubUserAgentInput").value = "Happ/2.4.1 (Android)";
  if (document.getElementById("settingsSubSendHwidChk")) document.getElementById("settingsSubSendHwidChk").checked = true;
  if (document.getElementById("settingsSubInsecureChk")) document.getElementById("settingsSubInsecureChk").checked = false;
  if (document.getElementById("settingsSubFormTitle")) document.getElementById("settingsSubFormTitle").textContent = "ADD SUBSCRIPTION";
  if (document.getElementById("btnSettingsSubSaveFetch")) document.getElementById("btnSettingsSubSaveFetch").innerHTML = "Add &amp; Fetch";
  if (document.getElementById("btnSettingsSubSaveOnly")) document.getElementById("btnSettingsSubSaveOnly").textContent = "Save";
  if (document.getElementById("btnSettingsSubCancel")) document.getElementById("btnSettingsSubCancel").className = "np-btn btn-sm hidden";
}

function editSettingsSub(id) {
  var s = null;
  for (var i = 0; i < cachedSubs.length; i++) {
    if (cachedSubs[i].id === id) { s = cachedSubs[i]; break; }
  }
  if (!s) return;
  document.getElementById("settingsSubEditId").value = s.id;
  document.getElementById("settingsSubNameInput").value = s.name || "";
  document.getElementById("settingsSubUrlInput").value = s.url || "";
  document.getElementById("settingsSubAutoSel").value = String(s.auto_update_hours || 0);
  document.getElementById("settingsSubIdentitySel").value = s.client_identity || "happ";
  document.getElementById("settingsSubUserAgentInput").value = s.user_agent || "Happ/2.4.1 (Android)";
  document.getElementById("settingsSubSendHwidChk").checked = (s.send_hwid !== false);
  document.getElementById("settingsSubInsecureChk").checked = !!s.insecure;
  document.getElementById("settingsSubFormTitle").textContent = "EDIT SUBSCRIPTION";
  document.getElementById("btnSettingsSubSaveFetch").innerHTML = "Save &amp; Fetch";
  document.getElementById("btnSettingsSubSaveOnly").textContent = "Save Changes";
  document.getElementById("btnSettingsSubCancel").className = "np-btn btn-sm";
}

function onSettingsSubUrlInput(val) {
  var v = String(val || "").trim();
  if (/^incy:\/\//i.test(v)) {
    document.getElementById("settingsSubIdentitySel").value = "incy";
    document.getElementById("settingsSubUserAgentInput").value = "Incy/1.9 (Android)";
  } else if (/^happ:\/\//i.test(v)) {
    document.getElementById("settingsSubIdentitySel").value = "happ";
    document.getElementById("settingsSubUserAgentInput").value = "Happ/2.4.1 (Android)";
  }
}

function onSettingsSubIdentityChange(idVal) {
  var uaEl = document.getElementById("settingsSubUserAgentInput");
  if (!uaEl) return;
  if (idVal === "happ") uaEl.value = "Happ/2.4.1 (Android)";
  else if (idVal === "incy") uaEl.value = "Incy/1.9 (Android)";
}

function saveSettingsSub(fetchNow) {
  var editId = document.getElementById("settingsSubEditId") ? document.getElementById("settingsSubEditId").value : "";
  var nameVal = document.getElementById("settingsSubNameInput") ? document.getElementById("settingsSubNameInput").value.trim() : "";
  var u = document.getElementById("settingsSubUrlInput").value.trim();
  if (!u) {
    showMsg("Enter a subscription, happ://, or incy:// URL first.");
    return;
  }
  var hrs = parseInt(document.getElementById("settingsSubAutoSel").value, 10) || 0;
  var identity = document.getElementById("settingsSubIdentitySel").value || "happ";
  var ua = document.getElementById("settingsSubUserAgentInput").value.trim();
  var sendHwid = document.getElementById("settingsSubSendHwidChk").checked;
  var insecure = document.getElementById("settingsSubInsecureChk").checked;
  if (fetchNow) { showMsg("Fetching subscription over direct WAN..."); }

  req("POST", "/api/sub", {
    action: editId ? "edit" : "add",
    id: editId,
    name: nameVal,
    url: u,
    sub_url: u,
    auto_update_hours: hrs,
    insecure: insecure,
    sub_insecure: insecure,
    fetch_now: !!fetchNow,
    client_identity: identity,
    user_agent: ua,
    send_hwid: sendHwid
  }, function (code, text) {
    if (code === 200) {
      var res = JSON.parse(text);
      showMsg(fetchNow ? ("Imported " + res.imported + " subscription nodes.") : (editId ? "Subscription updated." : "Subscription added."));
      resetSettingsSubForm();
      refreshStatus();
    } else {
      var err = {};
      try { err = JSON.parse(text); } catch (e) { }
      showMsg("Sub error: " + (err.error || text));
      refreshStatus();
    }
  });
}

function fetchSub(id) {
  showMsg("Updating subscription over direct WAN...");
  req("POST", "/api/sub", { action: "fetch", id: id }, function (code, text) {
    if (code === 200) {
      var res = JSON.parse(text);
      showMsg("Updated subscription (" + res.imported + " nodes). Active node preserved.");
      refreshStatus();
    } else {
      var err = {};
      try { err = JSON.parse(text); } catch (e) { }
      showMsg("Sub update error: " + (err.error || text));
    }
  });
}

function updateAllSubs() {
  showMsg("Updating all enabled subscriptions over direct WAN...");
  req("POST", "/api/sub", { action: "fetch", id: "" }, function (code, text) {
    if (code === 200) {
      var res = JSON.parse(text);
      var msg = "Updated all subscriptions (" + res.imported + " nodes).";
      if (res.warnings && res.warnings.length) {
        msg += " Warnings: " + res.warnings.join("; ");
      }
      showMsg(msg);
      refreshStatus();
    } else {
      var err = {};
      try { err = JSON.parse(text); } catch (e) { }
      showMsg("Sub update error: " + (err.error || text));
    }
  });
}

function toggleSub(id) {
  req("POST", "/api/sub", { action: "toggle", id: id }, function (code, text) {
    if (code === 200) {
      refreshStatus();
    } else {
      showMsg("Error toggling subscription: " + text);
    }
  });
}

function deleteSub(id) {
  if (document.getElementById("subEditId") && document.getElementById("subEditId").value === id) {
    resetSubForm();
  }
  if (document.getElementById("settingsSubEditId") && document.getElementById("settingsSubEditId").value === id) {
    resetSettingsSubForm();
  }
  req("POST", "/api/sub", { action: "delete", id: id }, function (code, text) {
    if (code === 200) {
      showMsg("Subscription deleted.");
      refreshStatus();
    } else {
      showMsg("Error deleting subscription: " + text);
    }
  });
}

function pingOne(id, kind) {
  var k = (kind === "tcp") ? "tcp" : "url";
  showMsg(k === "tcp" ? "Testing TCP handshake..." : "Testing URL HTTP 204 delay...");
  req("POST", "/api/ping", { id: id, kind: k, select_fastest: false }, function () {
    showMsg((k === "tcp" ? "TCP ping" : "URL delay") + " test complete.");
    refreshStatus();
  });
}

function pingAll(selectFastest, kind, targetIds) {
  var k = (kind === "tcp") ? "tcp" : "url";
  var body = { id: "", kind: k, select_fastest: !!selectFastest };
  if (targetIds && targetIds.length) {
    body.ids = targetIds;
  }
  showMsg(selectFastest
    ? ("Testing URL delay across all nodes & selecting fastest...")
    : (targetIds && targetIds.length
      ? ("Pinging " + targetIds.length + " selected servers...")
      : (k === "tcp" ? "Running TCP handshake ping across all nodes..." : "Running URL HTTP 204 delay across all nodes...")));
  req("POST", "/api/ping", body, function () {
    showMsg(selectFastest ? "Switched to fastest reachable node." : "Node latencies updated.");
    refreshStatus();
  });
}

function speedTestOne(id) {
  showMsg("Running throughput benchmark...");
  req("POST", "/api/speedtest", { id: id }, function (code, text) {
    if (code === 200) {
      showMsg("Speed test complete.");
      refreshStatus();
    } else {
      showMsg("Speed test error: " + text);
    }
  });
}

function speedTestAll() {
  showMsg("Benchmarking throughput across all nodes...");
  req("POST", "/api/speedtest", { id: "" }, function (code, text) {
    if (code === 200) {
      showMsg("Speed benchmark complete for all nodes.");
      refreshStatus();
    } else {
      showMsg("Speed test error: " + text);
    }
  });
}

function triggerQrScan() {
  var fi = document.getElementById("nodeQrFileInput");
  if (fi) fi.click();
}

function handleQrFileChange(ev) {
  var inp = ev && ev.target;
  var file = (inp && inp.files) ? inp.files[0] : null;
  if (inp) inp.value = "";
  if (!file) return;

  var Detector = window.BarcodeDetector;
  if (!Detector || !window.createImageBitmap) {
    showMsg("QR image scanner not supported in this browser \u2014 paste URI or JSON instead.");
    return;
  }
  var detector = new Detector({ formats: ["qr_code"] });
  window.createImageBitmap(file).then(function (bitmap) {
    return detector.detect(bitmap);
  }).then(function (codes) {
    var raw = (codes && codes[0] && codes[0].rawValue) ? String(codes[0].rawValue).trim() : "";
    if (!raw) {
      showMsg("No QR payload detected in image.");
      return;
    }
    var uriEl = document.getElementById("uriInput");
    if (uriEl) uriEl.value = raw;
    importURI();
  }).catch(function () {
    showMsg("Could not read QR code from image \u2014 paste the URI manually.");
  });
}

function importURI() {
  var uri = document.getElementById("uriInput").value;
  if (!uri) { return; }
  req("POST", "/api/nodes", { action: "import", uri: uri }, function (code, text) {
    if (code === 200) {
      var res = {};
      try { res = JSON.parse(text); } catch (e) { }
      document.getElementById("uriInput").value = "";
      closeNodePanels();
      if (res && res.routing_imported) {
        showMsg("Imported Happ routing rules (" + (res.name || "profile") + ").");
      } else if (res && res.sub_imported) {
        showMsg("Imported " + (res.imported || 0) + " servers from encrypted subscription.");
      } else {
        showMsg((res && res.imported > 1) ? ("Imported " + res.imported + " nodes (first activated).") : "Node imported and activated.");
      }
      refreshStatus();
    } else {
      var err = {};
      try { err = JSON.parse(text); } catch (e) { }
      showMsg("Import error: " + (err.error || text));
    }
  });
}

function nodeAct(action, id) {
  req("POST", "/api/nodes", { action: action, id: id }, function () {
    if (action === "delete") showMsg("Server deleted.");
    refreshStatus();
  });
}

var APP_NAME_CACHE = {
  "com.whatsapp": "WhatsApp",
  "com.whatsapp.w4b": "WhatsApp Business",
  "org.telegram.messenger": "Telegram",
  "org.telegram.plus": "Telegram Plus",
  "com.instagram.android": "Instagram",
  "com.facebook.katana": "Facebook",
  "com.facebook.orca": "Messenger",
  "com.twitter.android": "X / Twitter",
  "com.google.android.youtube": "YouTube",
  "com.google.android.apps.youtube.music": "YouTube Music",
  "com.google.android.gm": "Gmail",
  "com.google.android.apps.maps": "Google Maps",
  "com.google.android.googlequicksearchbox": "Google Search",
  "com.android.chrome": "Google Chrome",
  "org.mozilla.firefox": "Firefox",
  "com.opera.browser": "Opera",
  "com.brave.browser": "Brave",
  "com.spotify.music": "Spotify",
  "com.netflix.mediaclient": "Netflix",
  "com.discord": "Discord",
  "tv.twitch.android.app": "Twitch",
  "com.reddit.frontpage": "Reddit",
  "com.tiktok.android": "TikTok",
  "com.snapchat.android": "Snapchat",
  "com.ubercab": "Uber",
  "com.valvesoftware.android.steam.community": "Steam",
  "com.termux": "Termux",
  "com.android.vending": "Google Play Store"
};

var KSU_LABEL_CACHE = {};

function hasKsuWebUI() {
  return !!(window.ksu || window.$packageManager);
}

function getKsuAppLabel(pkg) {
  if (KSU_LABEL_CACHE.hasOwnProperty(pkg)) return KSU_LABEL_CACHE[pkg];
  var label = "";
  try {
    if (window.$packageManager && typeof window.$packageManager.getApplicationLabel === "function") {
      label = String(window.$packageManager.getApplicationLabel(pkg) || "").trim();
    } else if (window.ksu && typeof window.ksu.getPackagesInfo === "function") {
      var raw = window.ksu.getPackagesInfo(JSON.stringify([pkg]));
      var arr = JSON.parse(raw || "[]");
      if (arr && arr[0] && arr[0].appLabel) label = String(arr[0].appLabel).trim();
    }
  } catch (e) { }
  KSU_LABEL_CACHE[pkg] = label;
  return label;
}

function formatAppLabel(pkg, backendLabel) {
  if (backendLabel && String(backendLabel).trim()) return String(backendLabel).trim();
  var ksuLbl = getKsuAppLabel(pkg);
  if (ksuLbl && ksuLbl !== pkg) return ksuLbl;
  if (APP_NAME_CACHE[pkg]) return APP_NAME_CACHE[pkg];
  var parts = String(pkg || "").split(".");
  var last = parts[parts.length - 1] || "";
  if (last.length <= 3 && parts.length > 2) {
    last = parts[parts.length - 2];
  }
  if (!last) return pkg;
  return last.charAt(0).toUpperCase() + last.slice(1).replace(/([A-Z])/g, " $1").trim();
}

function buildAppIconHtml(pkg) {
  var vis = getAppVisual(pkg);
  var svg = getAppGlyphSvg(pkg);
  if (hasKsuWebUI()) {
    return '<div class="app-squircle" style="background-color:' + vis.bg + ';border-color:' + vis.border + ';color:' + vis.fg + '" aria-hidden="true">' +
      '<img class="app-real-icon" src="ksu://icon/' + encodeURIComponent(pkg) + '" alt="" loading="lazy" onerror="this.style.display=\'none\';this.nextElementSibling.style.display=\'inline-flex\'">' +
      '<span style="display:none;align-items:center;justify-content:center">' + svg + '</span>' +
    '</div>';
  }
  return '<div class="app-squircle" style="background-color:' + vis.bg + ';border-color:' + vis.border + ';color:' + vis.fg + '" aria-hidden="true">' + svg + '</div>';
}

function buildUserProfileBadge(app) {
  var uidUser = Number(app && app.user_id) || 0;
  if (uidUser <= 0) return "";
  var lbl = (uidUser === 10 || uidUser === 11 || uidUser === 12) ? "Work" : ("User " + uidUser);
  return '<span class="app-user-badge">' + esc(lbl) + '</span>';
}

function getAppVisual(pkg) {
  var p = String(pkg || "").toLowerCase();
  if (p.indexOf("whatsapp") !== -1) return { bg: "rgba(37, 211, 102, 0.14)", border: "rgba(37, 211, 102, 0.32)", fg: "#4ade80" };
  if (p.indexOf("telegram") !== -1) return { bg: "rgba(56, 189, 248, 0.14)", border: "rgba(56, 189, 248, 0.32)", fg: "#38bdf8" };
  if (p.indexOf("youtube") !== -1 || p.indexOf("netflix") !== -1) return { bg: "rgba(239, 68, 68, 0.15)", border: "rgba(239, 68, 68, 0.34)", fg: "#f87171" };
  if (p.indexOf("spotify") !== -1 || p.indexOf("music") !== -1) return { bg: "rgba(34, 197, 94, 0.14)", border: "rgba(34, 197, 94, 0.32)", fg: "#4ade80" };
  if (p.indexOf("instagram") !== -1) return { bg: "rgba(236, 72, 153, 0.14)", border: "rgba(236, 72, 153, 0.32)", fg: "#f472b6" };
  if (p.indexOf("discord") !== -1) return { bg: "rgba(129, 140, 248, 0.15)", border: "rgba(129, 140, 248, 0.34)", fg: "#818cf8" };
  if (p.indexOf("chrome") !== -1 || p.indexOf("maps") !== -1) return { bg: "rgba(96, 165, 250, 0.14)", border: "rgba(96, 165, 250, 0.3)", fg: "#60a5fa" };
  if (p.indexOf("firefox") !== -1 || p.indexOf("brave") !== -1 || p.indexOf("reddit") !== -1) return { bg: "rgba(251, 146, 60, 0.14)", border: "rgba(251, 146, 60, 0.32)", fg: "#fb923c" };
  if (p.indexOf("vending") !== -1) return { bg: "rgba(45, 212, 191, 0.14)", border: "rgba(45, 212, 191, 0.3)", fg: "#2dd4bf" };
  if (p.indexOf("gm") !== -1 || p.indexOf("mail") !== -1) return { bg: "rgba(248, 113, 113, 0.14)", border: "rgba(248, 113, 113, 0.3)", fg: "#fca5a5" };
  if (p.indexOf("termux") !== -1) return { bg: "rgba(244, 244, 245, 0.1)", border: "rgba(244, 244, 245, 0.24)", fg: "#f4f4f5" };
  return { bg: "rgba(244, 244, 245, 0.08)", border: "rgba(255, 255, 255, 0.16)", fg: "#e4e4e7" };
}

function getAppGlyphSvg(pkg) {
  var p = String(pkg || "").toLowerCase();
  if (p.indexOf("chrome") !== -1 || p.indexOf("firefox") !== -1 || p.indexOf("opera") !== -1 || p.indexOf("brave") !== -1 || p.indexOf("search") !== -1) {
    return '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg>';
  }
  if (p.indexOf("whatsapp") !== -1 || p.indexOf("telegram") !== -1 || p.indexOf("discord") !== -1 || p.indexOf("orca") !== -1 || p.indexOf("snapchat") !== -1) {
    return '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>';
  }
  if (p.indexOf("instagram") !== -1) {
    return '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="5"/><circle cx="12" cy="12" r="4"/><circle cx="17.5" cy="6.5" r="1" fill="currentColor" stroke="none"/></svg>';
  }
  if (p.indexOf("twitter") !== -1 || p.indexOf("reddit") !== -1) {
    return '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M8 14s1.5 2 4 2 4-2 4-2"/><path d="M9 9h.01M15 9h.01" stroke-width="2.4"/></svg>';
  }
  if (p.indexOf("youtube") !== -1 || p.indexOf("netflix") !== -1 || p.indexOf("twitch") !== -1 || p.indexOf("tiktok") !== -1) {
    return '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><polygon points="7 5 19 12 7 19 7 5"/></svg>';
  }
  if (p.indexOf("spotify") !== -1 || p.indexOf("music") !== -1) {
    return '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/></svg>';
  }
  if (p.indexOf("gm") !== -1 || p.indexOf("mail") !== -1) {
    return '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="2.5"/><path d="m3 7 9 6 9-6"/></svg>';
  }
  if (p.indexOf("maps") !== -1 || p.indexOf("uber") !== -1) {
    return '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 21s7-6.2 7-11.5A7 7 0 0 0 5 9.5C5 14.8 12 21 12 21z"/><circle cx="12" cy="9.5" r="2.5"/></svg>';
  }
  if (p.indexOf("termux") !== -1) {
    return '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>';
  }
  if (p.indexOf("vending") !== -1 || p.indexOf("steam") !== -1) {
    return '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M6 2L3 6v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V6l-3-4z"/><line x1="3" y1="6" x2="21" y2="6"/><path d="M16 10a4 4 0 0 1-8 0"/></svg>';
  }
  return '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="6" height="6" rx="1.5"/><rect x="14" y="4" width="6" height="6" rx="1.5"/><rect x="4" y="14" width="6" height="6" rx="1.5"/><rect x="14" y="14" width="6" height="6" rx="1.5"/></svg>';
}

var selectedUIDMap = {};

function currentSelectedUIDArray(mapObj) {
  var src = mapObj || selectedUIDMap;
  var out = [];
  for (var k in src) {
    if (src.hasOwnProperty(k) && src[k]) {
      out.push(parseInt(k, 10));
    }
  }
  return out;
}

function toggleAppSplitMaster(enable) {
  var targetMode = enable ? (lastSplitMode === "proxy" ? "proxy" : "bypass") : "whole";
  setAppMode(targetMode, true);
}

function setAppMode(mode, persist) {
  var m = (mode === "proxy" || mode === "bypass") ? mode : "whole";
  appModeOverride = m;
  if (m === "proxy" || m === "bypass") {
    lastSplitMode = m;
  }
  var selEl = document.getElementById("appModeSel");
  if (selEl) selEl.value = m;

  var masterChk = document.getElementById("appSplitMasterChk");
  if (masterChk) masterChk.checked = (m !== "whole");

  var chipProxy = document.getElementById("appChip-proxy");
  var chipBypass = document.getElementById("appChip-bypass");
  if (chipProxy) chipProxy.className = (m === "proxy") ? "mode-chip active" : "mode-chip";
  if (chipBypass) chipBypass.className = (m === "bypass") ? "mode-chip active" : "mode-chip";

  var capEl = document.getElementById("splitPolicyCaption");
  if (capEl) {
    capEl.textContent = (m === "proxy")
      ? "Only the apps listed below use the proxy; every other app connects directly."
      : "Apps listed below bypass the proxy directly; all other phone apps use the proxy.";
  }

  var wholePanel = document.getElementById("wholePhonePanel");
  var splitContent = document.getElementById("appSplitContent");
  if (wholePanel) wholePanel.className = (m === "whole") ? "whole-mode-panel" : "whole-mode-panel hidden";
  if (splitContent) splitContent.className = (m === "whole") ? "hidden" : "";

  renderApps();

  if (persist) {
    var uids = currentSelectedUIDArray();
    req("POST", "/api/apps", { app_filter_mode: m, selected_uids: uids }, function (code) {
      if (code === 200) {
        showMsg(m === "whole"
          ? "Whole Phone mode active \u00b7 All apps follow routing rules."
          : ("App split updated (" + uids.length + " apps \u00b7 " + (m === "proxy" ? "Proxy Only" : "Skip Proxy") + ")."));
      }
    });
  }
}

function syncAppLeakGuardUI() {
  var chk = document.getElementById("appLeakGuardChk");
  var ico = document.getElementById("appLeakGuardIco");
  var sub = document.getElementById("appLeakGuardSub");
  if (chk) chk.checked = !!appLeakGuardEnabled;
  if (ico) ico.className = appLeakGuardEnabled ? "ns-ico ns-ico-guard" : "ns-ico";
  if (sub) {
    sub.innerHTML = appLeakGuardEnabled
      ? '<span class="ns-st-guard">On</span> &middot; Blocks bypassed apps from reaching local proxy ports'
      : '<span class="ns-st-off">Off</span> &middot; Block bypassed apps from reaching local proxy ports';
  }
}

function toggleAppLeakGuard(checked) {
  appLeakGuardEnabled = !!checked;
  syncAppLeakGuardUI();
  var mode = (document.getElementById("appModeSel") || {}).value || "whole";
  req("POST", "/api/apps", {
    app_filter_mode: mode,
    selected_uids: currentSelectedUIDArray(selectedUIDMap),
    force_proxy_uids: currentSelectedUIDArray(forceProxyUIDMap),
    app_leak_guard: appLeakGuardEnabled
  }, function (code) {
    if (code === 200) {
      showMsg("Bypassed-app leak guard " + (appLeakGuardEnabled ? "enabled." : "disabled."));
    } else {
      showMsg("Error updating leak guard.");
    }
  });
}

function renderForceProxyApps() {
  var list = [];
  for (var i = 0; i < cachedApps.length; i++) {
    if (forceProxyUIDMap[cachedApps[i].uid]) list.push(cachedApps[i]);
  }
  var lbl = document.getElementById("forceProxyLabel");
  if (lbl) lbl.textContent = "FORCE-PROXY APPS (" + list.length + ")";
  var emptyBox = document.getElementById("forceProxyEmpty");
  var box = document.getElementById("forceProxyList");
  if (!emptyBox || !box) return;
  if (!list.length) {
    emptyBox.className = "notice-bar";
    box.className = "ns-app-list hidden";
    box.innerHTML = "";
    return;
  }
  emptyBox.className = "notice-bar hidden";
  box.className = "ns-app-list";
  var html = "";
  for (var j = 0; j < list.length; j++) {
    var app = list[j];
    var label = formatAppLabel(app.package, app.label);
    html += '<div class="ns-app-row">' +
      buildAppIconHtml(app.package) +
      '<div class="app-info-col">' +
        '<div class="app-name-row"><b>' + esc(label) + '</b>' + buildUserProfileBadge(app) + '</div>' +
        '<div class="app-pkg">' + esc(app.package) + ' &middot; UID ' + app.uid + '</div>' +
      '</div>' +
      '<div class="app-row-end">' +
        '<span class="app-route-state is-force"><span class="app-route-dot" aria-hidden="true"></span>Force Proxy</span>' +
        '<button type="button" class="app-remove-btn" aria-label="Remove ' + escAttr(label) + '" title="Remove" onclick="removeForceProxyApp(' + app.uid + ')">' +
          '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M18 6L6 18M6 6l12 12"/></svg>' +
        '</button>' +
      '</div>' +
    '</div>';
  }
  box.innerHTML = html;
}

function removeForceProxyApp(uid) {
  delete forceProxyUIDMap[uid];
  renderForceProxyApps();
  var mode = (document.getElementById("appModeSel") || {}).value || "whole";
  var forceUids = currentSelectedUIDArray(forceProxyUIDMap);
  req("POST", "/api/apps", {
    app_filter_mode: mode,
    selected_uids: currentSelectedUIDArray(selectedUIDMap),
    force_proxy_uids: forceUids,
    app_leak_guard: appLeakGuardEnabled
  }, function (code) {
    if (code === 200) {
      showMsg("Force-proxy app removed (" + forceUids.length + " active).");
    }
  });
}

function loadApps() {
  req("GET", "/api/apps", null, function (code, text) {
    if (code !== 200) { return; }
    var d = JSON.parse(text);
    cachedApps = d.apps || [];
    selectedUIDMap = {};
    var uids = d.selected_uids || [];
    for (var i = 0; i < uids.length; i++) { selectedUIDMap[uids[i]] = true; }

    forceProxyUIDMap = {};
    var fUids = d.force_proxy_uids || [];
    for (var j = 0; j < fUids.length; j++) { forceProxyUIDMap[fUids[j]] = true; }

    appLeakGuardEnabled = !!d.app_leak_guard;
    syncAppLeakGuardUI();

    var resolvedMode = d.app_filter_mode || "whole";
    if (resolvedMode === "bypass" && uids.length === 0) {
      resolvedMode = appModeOverride || "whole";
    }
    setAppMode(resolvedMode, false);
    renderForceProxyApps();
  });
}

function renderApps() {
  var mode = (document.getElementById("appModeSel") || {}).value || "whole";
  var enabled = [];
  for (var i = 0; i < cachedApps.length; i++) {
    if (selectedUIDMap[cachedApps[i].uid]) enabled.push(cachedApps[i]);
  }

  var masterSubEl = document.getElementById("appSplitMasterSub");
  if (masterSubEl) {
    masterSubEl.textContent = (mode === "whole")
      ? "Off \u00b7 Whole phone routes via active policy"
      : ("On \u00b7 " + (mode === "proxy" ? "Proxy Only" : "Skip Proxy") + " (" + enabled.length + " selected)");
  }

  var lblEl = document.getElementById("enabledAppsLabel");
  var hintEl = document.getElementById("enabledAppsHint");
  var emptyDescEl = document.getElementById("emptyAppsDesc");
  if (lblEl) {
    lblEl.textContent = (mode === "proxy" ? "PROXIED APPS" : "SKIPPED APPS") + " (" + enabled.length + ")";
  }
  if (hintEl) {
    hintEl.textContent = (mode === "proxy") ? "Exclusive tunnel" : "Direct bypass";
  }
  if (emptyDescEl) {
    emptyDescEl.textContent = (mode === "proxy")
      ? "Select apps to route exclusively through Nothing Proxy."
      : "Select apps that should skip Nothing Proxy and connect directly.";
  }

  var box = document.getElementById("appList");
  var emptyBox = document.getElementById("emptyAppsPanel");
  if (!box || !emptyBox) return;

  if (enabled.length === 0) {
    emptyBox.className = "empty-apps-panel";
    box.className = "ns-app-list hidden";
    box.innerHTML = "";
    return;
  }

  emptyBox.className = "empty-apps-panel hidden";
  box.className = "ns-app-list";

  var html = "";
  var isProxy = (mode === "proxy");
  for (var j = 0; j < enabled.length; j++) {
    var app = enabled[j];
    var label = formatAppLabel(app.package, app.label);
    html += '<div class="ns-app-row">' +
      buildAppIconHtml(app.package) +
      '<div class="app-info-col">' +
        '<div class="app-name-row"><b>' + esc(label) + '</b>' + buildUserProfileBadge(app) + '</div>' +
        '<div class="app-pkg">' + esc(app.package) + ' &middot; UID ' + app.uid + '</div>' +
      '</div>' +
      '<div class="app-row-end">' +
        '<span class="app-route-state' + (isProxy ? ' is-proxy' : ' is-direct') + '"><span class="app-route-dot" aria-hidden="true"></span>' + (isProxy ? 'Proxied' : 'Direct') + '</span>' +
        '<button type="button" class="app-remove-btn" aria-label="Remove ' + escAttr(label) + '" title="Remove" onclick="removeEnabledApp(' + app.uid + ')">' +
          '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M18 6L6 18M6 6l12 12"/></svg>' +
        '</button>' +
      '</div>' +
    '</div>';
  }
  box.innerHTML = html;
}

function removeEnabledApp(uid) {
  delete selectedUIDMap[uid];
  renderApps();
  var mode = (document.getElementById("appModeSel") || {}).value || "bypass";
  var uids = currentSelectedUIDArray(selectedUIDMap);
  req("POST", "/api/apps", {
    app_filter_mode: (mode === "proxy" ? "proxy" : "bypass"),
    selected_uids: uids,
    force_proxy_uids: currentSelectedUIDArray(forceProxyUIDMap),
    app_leak_guard: appLeakGuardEnabled
  }, function (code) {
    if (code === 200) {
      showMsg("App removed (" + uids.length + " active).");
    }
  });
}

function openAppPicker(target) {
  appPickerTarget = (target === "force") ? "force" : "split";
  var srcMap = (appPickerTarget === "force") ? forceProxyUIDMap : selectedUIDMap;
  pickerDraftMap = {};
  for (var k in srcMap) {
    if (srcMap.hasOwnProperty(k) && srcMap[k]) {
      pickerDraftMap[k] = true;
    }
  }
  var modal = document.getElementById("appPickerModal");
  if (modal) {
    var h2 = modal.querySelector(".picker-head-copy h2");
    if (h2) h2.textContent = (appPickerTarget === "force") ? "Force-Proxy Apps" : "Select Apps";
  }
  pickerFilterKind = "all";
  var pSearch = document.getElementById("pickerSearch");
  if (pSearch) pSearch.value = "";
  setPickerFilter("all");
  if (modal) modal.className = "modal-bg sheet-backdrop";
  if (pSearch) pSearch.focus();
}

function closeAppPicker() {
  var modal = document.getElementById("appPickerModal");
  if (modal) modal.className = "modal-bg sheet-backdrop hidden";
}

function setPickerFilter(kind) {
  pickerFilterKind = kind || "all";
  var allBtn = document.getElementById("pickerFilter-all");
  var selBtn = document.getElementById("pickerFilter-selected");
  if (allBtn) allBtn.className = (pickerFilterKind === "all") ? "picker-pill active" : "picker-pill";
  if (selBtn) selBtn.className = (pickerFilterKind === "selected") ? "picker-pill active" : "picker-pill";
  renderPickerApps();
}

function clearPickerSearch() {
  var s = document.getElementById("pickerSearch");
  if (s) s.value = "";
  renderPickerApps();
}

function togglePickerDraftUID(uid) {
  if (pickerDraftMap[uid]) delete pickerDraftMap[uid];
  else pickerDraftMap[uid] = true;
  renderPickerApps();
}

function selectAllPickerDraft() {
  var qEl = document.getElementById("pickerSearch");
  var q = qEl ? qEl.value.toLowerCase().trim() : "";
  for (var i = 0; i < cachedApps.length; i++) {
    var a = cachedApps[i];
    var lbl = formatAppLabel(a.package, a.label).toLowerCase();
    if (q && a.package.toLowerCase().indexOf(q) === -1 && lbl.indexOf(q) === -1) continue;
    pickerDraftMap[a.uid] = true;
  }
  renderPickerApps();
}

function clearPickerDraft() {
  pickerDraftMap = {};
  renderPickerApps();
}

function renderPickerApps() {
  var qEl = document.getElementById("pickerSearch");
  var q = qEl ? qEl.value.toLowerCase().trim() : "";
  var clr = document.getElementById("pickerSearchClear");
  if (clr) clr.className = q ? "search-clear" : "search-clear hidden";

  var draftCount = currentSelectedUIDArray(pickerDraftMap).length;
  var mode = (document.getElementById("appModeSel") || {}).value || "bypass";
  var modeText = (appPickerTarget === "force")
    ? "Force-Proxy (Override Bypass)"
    : ((mode === "proxy") ? "Proxy Only" : "Skip Proxy");

  var subEl = document.getElementById("pickerSubtitle");
  if (subEl) subEl.textContent = draftCount + " of " + cachedApps.length + " selected \u00b7 " + modeText;

  var allBtn = document.getElementById("pickerFilter-all");
  var selBtn = document.getElementById("pickerFilter-selected");
  if (allBtn) allBtn.textContent = "All (" + cachedApps.length + ")";
  if (selBtn) selBtn.textContent = "Selected (" + draftCount + ")";

  var saveBtn = document.getElementById("btnSavePicker");
  if (saveBtn) saveBtn.textContent = "Apply (" + draftCount + ")";

  var box = document.getElementById("pickerAppList");
  if (!box) return;

  var filtered = [];
  for (var i = 0; i < cachedApps.length; i++) {
    var a = cachedApps[i];
    var isSel = !!pickerDraftMap[a.uid];
    if (pickerFilterKind === "selected" && !isSel) continue;
    if (q) {
      var lbl = formatAppLabel(a.package, a.label).toLowerCase();
      if (lbl.indexOf(q) === -1 && a.package.toLowerCase().indexOf(q) === -1 && String(a.uid).indexOf(q) === -1) continue;
    }
    filtered.push(a);
  }

  if (!filtered.length) {
    box.innerHTML = '<div class="picker-empty-msg">No apps match your search or filter.</div>';
    return;
  }

  var html = "";
  for (var j = 0; j < filtered.length; j++) {
    var app = filtered[j];
    var sel = !!pickerDraftMap[app.uid];
    var label = formatAppLabel(app.package, app.label);
    html += '<div role="button" tabindex="0" class="ns-app-row clickable' + (sel ? ' is-selected' : '') + '" onclick="togglePickerDraftUID(' + app.uid + ')">' +
      buildAppIconHtml(app.package) +
      '<div class="app-info-col">' +
        '<div class="app-name-row"><b>' + esc(label) + '</b>' + buildUserProfileBadge(app) + '</div>' +
        '<div class="app-pkg">' + esc(app.package) + ' &middot; UID ' + app.uid + '</div>' +
      '</div>' +
      '<span class="picker-check' + (sel ? ' checked' : '') + '" aria-hidden="true">' +
        (sel ? '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>' : '') +
      '</span>' +
    '</div>';
  }
  box.innerHTML = html;
}

function saveAppPicker() {
  var targetMap = {};
  for (var k in pickerDraftMap) {
    if (pickerDraftMap.hasOwnProperty(k) && pickerDraftMap[k]) {
      targetMap[k] = true;
    }
  }
  if (appPickerTarget === "force") {
    forceProxyUIDMap = targetMap;
    closeAppPicker();
    renderForceProxyApps();
    var modeNow = (document.getElementById("appModeSel") || {}).value || "whole";
    var fUids = currentSelectedUIDArray(forceProxyUIDMap);
    showMsg("Applying force-proxy rules (" + fUids.length + " apps)...");
    req("POST", "/api/apps", {
      app_filter_mode: modeNow,
      selected_uids: currentSelectedUIDArray(selectedUIDMap),
      force_proxy_uids: fUids,
      app_leak_guard: appLeakGuardEnabled
    }, function (code) {
      if (code === 200) {
        showMsg("Force-proxy list updated (" + fUids.length + " apps).");
      } else {
        showMsg("Error applying force-proxy rules.");
      }
    });
    return;
  }

  selectedUIDMap = targetMap;
  closeAppPicker();
  renderApps();

  var uids = currentSelectedUIDArray(selectedUIDMap);
  var mode = (document.getElementById("appModeSel") || {}).value || "bypass";
  var apiMode = (mode === "proxy") ? "proxy" : "bypass";
  showMsg("Applying per-app iptables UID rules (" + uids.length + " apps)...");
  req("POST", "/api/apps", {
    app_filter_mode: apiMode,
    selected_uids: uids,
    force_proxy_uids: currentSelectedUIDArray(forceProxyUIDMap),
    app_leak_guard: appLeakGuardEnabled
  }, function (code) {
    if (code === 200) {
      showMsg("App split updated (" + uids.length + " apps \u00b7 " + (mode === "proxy" ? "Proxy Only" : "Skip Proxy") + ").");
    } else {
      showMsg("Error applying split tunneling rules.");
    }
  });
}

function loadConfig() {
  req("GET", "/api/config", null, function (code, text) {
    if (code === 200) { document.getElementById("cfgEditor").value = text; }
  });
}

function saveConfig() {
  var raw = document.getElementById("cfgEditor").value;
  req("POST", "/api/config", { raw_json: raw }, function (code, text) {
    if (code === 200) { showMsg("Saved config.json and restarted Xray."); refreshStatus(); }
    else {
      var err = JSON.parse(text);
      showMsg(err.error || "Save failed");
    }
  });
}

function askResetConfig(showConfirm) {
  var askBtn = document.getElementById("btnResetCfgAsk");
  var wrap = document.getElementById("confirmResetCfgWrap");
  if (askBtn) askBtn.className = showConfirm ? "np-btn btn-red hidden" : "np-btn btn-red";
  if (wrap) wrap.className = showConfirm ? "row" : "row hidden";
}

function resetConfig() {
  askResetConfig(false);
  req("POST", "/api/config/reset", {}, function (code, text) {
    if (code === 200) {
      showMsg("Config reset to default and restarted Xray.");
      loadConfig();
      refreshStatus();
    } else {
      showMsg("Reset failed: " + text);
    }
  });
}

function downloadBackup() {
  window.location.href = "/api/backup?download=1";
}

function viewBackupJSON() {
  var wrap = document.getElementById("backupJsonWrap");
  if (wrap) { wrap.className = ""; }
  showMsg("Generating backup JSON...");
  req("GET", "/api/backup", null, function (code, text) {
    if (code === 200) {
      var box = document.getElementById("backupJsonBox");
      if (box) {
        box.value = text;
        box.select();
        try { document.execCommand("copy"); } catch (e) { }
      }
      showMsg("Backup JSON loaded (ready to copy or restore).");
    } else {
      showMsg("Backup error: " + text);
    }
  });
}

function toggleBackupPaste() {
  var wrap = document.getElementById("backupJsonWrap");
  if (!wrap) return;
  wrap.className = (wrap.className === "hidden") ? "" : "hidden";
}

function sendRestorePayload(rawText) {
  showMsg("Restoring backup...");
  var xhr = new XMLHttpRequest();
  xhr.open("POST", "/api/restore", true);
  xhr.setRequestHeader("Content-Type", "application/json");
  xhr.onreadystatechange = function () {
    if (xhr.readyState === 4) {
      if (xhr.status === 200) {
        var res = {};
        try { res = JSON.parse(xhr.responseText); } catch (e) { }
        subInitialized = false;
        dnsInitialized = false;
        transportInitialized = false;
        portsInitialized = false;
        probeInitialized = false;
        transportDirty = false;
        portsDirty = false;
        probeDirty = false;
        var fi = document.getElementById("restoreFileInput");
        if (fi) { fi.value = ""; }
        showMsg("Backup restored (" + (res.nodes || 0) + " nodes).");
        loadConfig();
        refreshStatus();
      } else {
        var err = xhr.responseText;
        try { err = JSON.parse(xhr.responseText).error || xhr.responseText; } catch (e) { }
        showMsg("Restore failed: " + err);
      }
    }
  };
  xhr.send(rawText);
}

function restoreBackup() {
  var fi = document.getElementById("restoreFileInput");
  if (fi && fi.files && fi.files.length > 0) {
    var reader = new FileReader();
    reader.onload = function (ev) {
      sendRestorePayload(ev.target.result || "");
    };
    reader.onerror = function () {
      showMsg("Failed to read selected backup file.");
    };
    reader.readAsText(fi.files[0]);
    return;
  }
  var box = document.getElementById("backupJsonBox");
  var raw = box ? box.value : "";
  if (raw && raw.trim()) {
    sendRestorePayload(raw);
    return;
  }
  showMsg("Choose a backup .json file or paste backup JSON first.");
}

function loadLogs() {
  req("GET", "/api/logs", null, function (code, text) {
    if (code === 200) {
      var box = document.getElementById("logBox");
      if (box) {
        box.innerHTML = esc(text || "(No log lines recorded yet)");
        box.scrollTop = box.scrollHeight;
      }
      var stLogsVal = document.getElementById("settingsLogsVal");
      if (stLogsVal) {
        var lines = String(text || "").split("\n");
        var cnt = 0;
        for (var i = 0; i < lines.length; i++) {
          if (lines[i].trim()) cnt++;
        }
        stLogsVal.textContent = String(cnt);
      }
    }
  });
}

function clearLogs() {
  req("DELETE", "/api/logs", null, function () { loadLogs(); showMsg("Logs cleared."); });
}

function downloadLogs() {
  window.location.href = "/api/logs?download=1";
}

function showEditModalErr(msg) {
  var el = document.getElementById("editModalErr");
  if (!el) return;
  if (!msg) {
    el.innerHTML = "";
    el.className = "alert-warn hidden";
  } else {
    el.innerHTML = esc(msg);
    el.className = "alert-warn";
  }
}

function setSelectOrAdd(id, val, fallback) {
  var sel = document.getElementById(id);
  if (!sel) return;
  var v = (val !== undefined && val !== null) ? String(val) : "";
  if (!v && fallback !== undefined) { v = String(fallback); }
  var found = false;
  for (var i = 0; i < sel.options.length; i++) {
    if (sel.options[i].value === v) { found = true; break; }
  }
  if (!found && v) {
    var opt = document.createElement("option");
    opt.value = v;
    opt.text = v;
    sel.appendChild(opt);
  }
  sel.value = v;
}

function normProtoUI(p) {
  var s = String(p || "vless").toLowerCase();
  if (s === "hysteria" || s === "hy2") return "hysteria2";
  if (s === "ss") return "shadowsocks";
  if (s === "wg") return "wireguard";
  return s;
}

function normNetUI(n) {
  var s = String(n || "tcp").toLowerCase();
  if (s === "splithttp") return "xhttp";
  if (s === "raw") return "tcp";
  if (s === "websocket") return "ws";
  return s;
}

function onEditProtocolChange() {
  var proto = document.getElementById("editNodeProtocol").value;
  var isVless = (proto === "vless");
  var isVmess = (proto === "vmess");
  var isTrojan = (proto === "trojan");
  var isSS = (proto === "shadowsocks");
  var isHy = (proto === "hysteria2");
  var isWg = (proto === "wireguard");

  document.getElementById("editAuthUUIDRow").className = (isVless || isVmess) ? "" : "hidden";
  document.getElementById("editAuthVlessRow").className = isVless ? "field-grid" : "field-grid hidden";
  document.getElementById("editAuthVmessRow").className = isVmess ? "field-grid" : "field-grid hidden";
  document.getElementById("editAuthSSMethodRow").className = isSS ? "" : "hidden";
  document.getElementById("editAuthPasswordRow").className = (isTrojan || isSS || isHy) ? "" : "hidden";
  document.getElementById("editAuthHyRow").className = isHy ? "" : "hidden";
  document.getElementById("editAuthWgRow").className = isWg ? "" : "hidden";
  document.getElementById("editPasswordLbl").innerHTML = isHy ? "Auth Password / Secret" : "Password";

  document.getElementById("editSecTransport").className = (isHy || isWg) ? "section-box hidden" : "section-box mb-8";
  document.getElementById("editSecSecurity").className = isWg ? "section-box hidden" : "section-box mb-8";
  document.getElementById("editSecTypeRow").className = (isHy || isWg) ? "hidden" : "";
  if (isHy) {
    document.getElementById("editNodeSecurity").value = "tls";
  }
  onEditNetworkChange();
  onEditSecurityChange();
}

function onEditNetworkChange() {
  var proto = document.getElementById("editNodeProtocol").value;
  if (proto === "hysteria2" || proto === "wireguard") return;
  var net = document.getElementById("editNodeNetwork").value;
  var tcpHdr = document.getElementById("editNodeTcpHeaderType").value;

  document.getElementById("editTransTcp").className = (net === "tcp") ? "" : "hidden";
  var showHostPath = (net === "ws" || net === "xhttp" || net === "httpupgrade" || (net === "tcp" && tcpHdr === "http"));
  document.getElementById("editTransHostPath").className = showHostPath ? "field-grid" : "field-grid hidden";
  document.getElementById("editTransXhttp").className = (net === "xhttp") ? "" : "hidden";
  document.getElementById("editTransGrpc").className = (net === "grpc") ? "" : "hidden";
  document.getElementById("editTransKcp").className = (net === "kcp") ? "field-grid" : "field-grid hidden";
}

function onEditSecurityChange() {
  var proto = document.getElementById("editNodeProtocol").value;
  var sec = (proto === "hysteria2") ? "tls" : document.getElementById("editNodeSecurity").value;
  var hasSec = (sec === "tls" || sec === "reality");
  document.getElementById("editSecFields").className = hasSec ? "" : "hidden";
  document.getElementById("editSecTlsOnly").className = (sec === "tls") ? "" : "hidden";
  document.getElementById("editSecRealityOnly").className = (sec === "reality") ? "" : "hidden";
}

function cloneJsonObj(o) {
  if (!o) return {};
  try { return JSON.parse(JSON.stringify(o)); } catch (e) { return {}; }
}

function populateEditModalFromNode(node, isNew) {
  showEditModalErr("");
  document.getElementById("editNodeIsNew").value = isNew ? "1" : "0";
  document.getElementById("editNodeId").value = isNew ? "" : (node.id || "");
  document.getElementById("editModalTitle").innerHTML = isNew ? "Create Proxy Node" : "Edit Proxy Node";
  document.getElementById("btnSaveEditNode").innerHTML = isNew ? "Create Node" : "Save Changes";
  document.getElementById("btnDuplicateNode").className = isNew ? "np-btn btn-blue hidden" : "np-btn btn-blue";

  var ob = cloneJsonObj(node.outbound);
  editingBaseOutbound = ob;

  var proto = normProtoUI(node.protocol || ob.protocol || "vless");
  setSelectOrAdd("editNodeProtocol", proto, "vless");
  document.getElementById("editNodeName").value = node.name || "";
  document.getElementById("editNodeAddress").value = node.address || "";
  document.getElementById("editNodePort").value = node.port || (proto === "shadowsocks" ? 8388 : (proto === "wireguard" ? 51820 : 443));
  document.getElementById("editNodeURI").value = "";
  document.getElementById("editNodeExportURI").value = "";

  var stg = ob.settings || {};
  var vnext0 = (stg.vnext && stg.vnext[0]) ? stg.vnext[0] : null;
  var user0 = (vnext0 && vnext0.users && vnext0.users[0]) ? vnext0.users[0] : null;
  var srv0 = (stg.servers && stg.servers[0]) ? stg.servers[0] : null;
  var peer0 = (stg.peers && stg.peers[0]) ? stg.peers[0] : null;

  if (peer0 && peer0.endpoint) {
    var ep = String(peer0.endpoint);
    var colIdx = ep.lastIndexOf(":");
    if (colIdx > 0) {
      var epH = ep.substring(0, colIdx).replace(/^\[|\]$/g, "");
      var epP = parseInt(ep.substring(colIdx + 1), 10);
      if (!document.getElementById("editNodeAddress").value && epH) {
        document.getElementById("editNodeAddress").value = epH;
      }
      if (!node.port && epP > 0) {
        document.getElementById("editNodePort").value = epP;
      }
    }
  }
  if (!document.getElementById("editNodeAddress").value) {
    document.getElementById("editNodeAddress").value = (vnext0 && vnext0.address) || (srv0 && srv0.address) || (typeof stg.address === "string" ? stg.address : "") || "";
  }
  if (!node.port) {
    var p = (vnext0 && vnext0.port) || (srv0 && srv0.port) || stg.port;
    if (p) document.getElementById("editNodePort").value = p;
  }

  document.getElementById("editNodeWgSecretKey").value = stg.secretKey || "";
  document.getElementById("editNodeWgPublicKey").value = (peer0 && peer0.publicKey) || "";
  document.getElementById("editNodeWgPSK").value = (peer0 && peer0.preSharedKey) || "";
  document.getElementById("editNodeWgAddress").value = (stg.address && stg.address.join) ? stg.address.join(", ") : "";
  document.getElementById("editNodeWgAllowedIPs").value = (peer0 && peer0.allowedIPs && peer0.allowedIPs.join) ? peer0.allowedIPs.join(", ") : "";
  var wgResVal = "";
  if (stg.reserved && stg.reserved.join) { wgResVal = stg.reserved.join(","); }
  else if (typeof stg.reserved === "string") { wgResVal = stg.reserved; }
  document.getElementById("editNodeWgReserved").value = wgResVal;
  document.getElementById("editNodeWgMTU").value = stg.mtu || "";
  document.getElementById("editNodeWgKeepAlive").value = (peer0 && peer0.keepAlive) || "";
  document.getElementById("editNodeWgNoKernelTun").checked = (stg.noKernelTun !== false);

  document.getElementById("editNodeUUID").value = (user0 && user0.id) || stg.id || "";
  setSelectOrAdd("editNodeFlow", (user0 && user0.flow) || stg.flow || "", "");
  document.getElementById("editNodeVlessEncryption").value = (user0 && user0.encryption) || stg.encryption || "none";
  document.getElementById("editNodeAlterId").value = (user0 && typeof user0.alterId === "number") ? user0.alterId : 0;
  setSelectOrAdd("editNodeVmessSecurity", (user0 && user0.security) || "auto", "auto");
  setSelectOrAdd("editNodeSSMethod", (srv0 && srv0.method) || "aes-256-gcm", "aes-256-gcm");

  var ss = ob.streamSettings || {};
  var hySet = ss.hysteriaSettings || {};
  document.getElementById("editNodePassword").value = (proto === "hysteria2") ? (hySet.auth || "") : ((srv0 && srv0.password) || "");
  document.getElementById("editNodeHyUp").value = hySet.up || "";
  document.getElementById("editNodeHyDown").value = hySet.down || "";

  var obfsType = "";
  var obfsPass = "";
  if (ss.finalmask && ss.finalmask.udp && ss.finalmask.udp[0]) {
    obfsType = ss.finalmask.udp[0].type || "";
    if (ss.finalmask.udp[0].settings) obfsPass = ss.finalmask.udp[0].settings.password || "";
  }
  setSelectOrAdd("editNodeHyObfsType", obfsType, "");
  document.getElementById("editNodeHyObfsPass").value = obfsPass;

  var netType = normNetUI(ss.network || "tcp");
  if (proto === "hysteria2") netType = "tcp";
  setSelectOrAdd("editNodeNetwork", netType, "tcp");

  var host = "";
  var path = "/";
  var tcpHdr = "none";
  if (netType === "tcp") {
    if (ss.tcpSettings && ss.tcpSettings.header && ss.tcpSettings.header.type === "http") {
      tcpHdr = "http";
      var reqObj = ss.tcpSettings.header.request || {};
      if (reqObj.path && reqObj.path.length) path = reqObj.path[0];
      if (reqObj.headers && reqObj.headers.Host && reqObj.headers.Host.length) host = reqObj.headers.Host[0];
    }
  } else if (netType === "ws") {
    var ws = ss.wsSettings || {};
    path = ws.path || "/";
    host = ws.host || (ws.headers && ws.headers.Host) || "";
  } else if (netType === "xhttp") {
    var xh = ss.xhttpSettings || ss.splithttpSettings || {};
    path = xh.path || "/";
    host = xh.host || "";
    setSelectOrAdd("editNodeXhttpMode", xh.mode || "", "");
  } else if (netType === "httpupgrade") {
    var hu = ss.httpupgradeSettings || {};
    path = hu.path || "/";
    host = hu.host || "";
  } else if (netType === "grpc") {
    var gs = ss.grpcSettings || {};
    document.getElementById("editNodeGrpcService").value = gs.serviceName || "";
    document.getElementById("editNodeGrpcAuthority").value = gs.authority || "";
    document.getElementById("editNodeGrpcMulti").checked = !!gs.multiMode;
  } else if (netType === "kcp") {
    var ks = ss.kcpSettings || {};
    setSelectOrAdd("editNodeKcpHeader", (ks.header && ks.header.type) || "none", "none");
    document.getElementById("editNodeKcpSeed").value = ks.seed || "";
  }
  setSelectOrAdd("editNodeTcpHeaderType", tcpHdr, "none");
  document.getElementById("editNodeHost").value = host;
  document.getElementById("editNodePath").value = path;

  var sec = (ss.security || "none").toLowerCase();
  if (proto === "hysteria2") sec = "tls";
  if (sec !== "tls" && sec !== "reality") sec = "none";
  setSelectOrAdd("editNodeSecurity", sec, "none");

  var sni = "";
  var fp = "";
  var alpn = "";
  var allowInsec = false;
  var pin = "";
  var pbk = "";
  var sid = "";
  var spx = "";

  if (sec === "tls") {
    var ts = ss.tlsSettings || {};
    sni = ts.serverName || "";
    fp = ts.fingerprint || "";
    if (ts.alpn && ts.alpn.length) alpn = ts.alpn.join(",");
    allowInsec = !!ts.allowInsecure;
    pin = ts.pinnedPeerCertificateSha256 || "";
  } else if (sec === "reality") {
    var rs = ss.realitySettings || {};
    sni = rs.serverName || "";
    fp = rs.fingerprint || "chrome";
    pbk = rs.publicKey || "";
    sid = rs.shortId || "";
    spx = rs.spiderX || "";
  }

  document.getElementById("editNodeSNI").value = sni;
  setSelectOrAdd("editNodeFP", fp, "");
  document.getElementById("editNodeALPN").value = alpn;
  document.getElementById("editNodeAllowInsecure").checked = allowInsec;
  document.getElementById("editNodePinnedSha256").value = pin;
  document.getElementById("editNodeRealityPBK").value = pbk;
  document.getElementById("editNodeRealitySID").value = sid;
  document.getElementById("editNodeRealitySPX").value = spx;
  var sockopt = ss.sockopt || {};
  setSelectOrAdd("editNodeDomainStrategy", sockopt.domainStrategy || "", "");

  document.getElementById("editNodeRawJSON").value = JSON.stringify(ob, null, 2);
  onEditProtocolChange();
}

function collectEditFormPayload(actionName, targetId) {
  return {
    action: actionName,
    full_edit: true,
    id: targetId || "",
    name: document.getElementById("editNodeName").value,
    protocol: document.getElementById("editNodeProtocol").value,
    address: document.getElementById("editNodeAddress").value,
    port: parseInt(document.getElementById("editNodePort").value, 10) || 0,
    uuid: document.getElementById("editNodeUUID").value,
    flow: document.getElementById("editNodeFlow").value,
    encryption: document.getElementById("editNodeVlessEncryption").value,
    alter_id: parseInt(document.getElementById("editNodeAlterId").value, 10) || 0,
    vmess_security: document.getElementById("editNodeVmessSecurity").value,
    password: document.getElementById("editNodePassword").value,
    ss_method: document.getElementById("editNodeSSMethod").value,
    network: document.getElementById("editNodeNetwork").value,
    tcp_header_type: document.getElementById("editNodeTcpHeaderType").value,
    host: document.getElementById("editNodeHost").value,
    path: document.getElementById("editNodePath").value,
    xhttp_mode: document.getElementById("editNodeXhttpMode").value,
    service_name: document.getElementById("editNodeGrpcService").value,
    grpc_authority: document.getElementById("editNodeGrpcAuthority").value,
    grpc_multi_mode: document.getElementById("editNodeGrpcMulti").checked,
    kcp_header_type: document.getElementById("editNodeKcpHeader").value,
    kcp_seed: document.getElementById("editNodeKcpSeed").value,
    security: document.getElementById("editNodeSecurity").value,
    sni: document.getElementById("editNodeSNI").value,
    fp: document.getElementById("editNodeFP").value,
    alpn: document.getElementById("editNodeALPN").value,
    allow_insecure: document.getElementById("editNodeAllowInsecure").checked,
    pinned_sha256: document.getElementById("editNodePinnedSha256").value,
    pbk: document.getElementById("editNodeRealityPBK").value,
    sid: document.getElementById("editNodeRealitySID").value,
    spx: document.getElementById("editNodeRealitySPX").value,
    hy_up: document.getElementById("editNodeHyUp").value,
    hy_down: document.getElementById("editNodeHyDown").value,
    obfs_type: document.getElementById("editNodeHyObfsType").value,
    obfs_password: document.getElementById("editNodeHyObfsPass").value,
    wg_secret_key: document.getElementById("editNodeWgSecretKey").value.trim(),
    wg_public_key: document.getElementById("editNodeWgPublicKey").value.trim(),
    wg_pre_shared_key: document.getElementById("editNodeWgPSK").value.trim(),
    wg_local_address: document.getElementById("editNodeWgAddress").value.trim(),
    wg_allowed_ips: document.getElementById("editNodeWgAllowedIPs").value.trim(),
    wg_reserved: document.getElementById("editNodeWgReserved").value.trim(),
    wg_mtu: parseInt(document.getElementById("editNodeWgMTU").value, 10) || 0,
    wg_keep_alive: parseInt(document.getElementById("editNodeWgKeepAlive").value, 10) || 0,
    wg_no_kernel_tun: document.getElementById("editNodeWgNoKernelTun").checked,
    sockopt_domain_strategy: document.getElementById("editNodeDomainStrategy").value
  };
}

function parseSplitListJS(raw) {
  var arr = String(raw || "").split(",");
  var out = [];
  for (var i = 0; i < arr.length; i++) {
    var s = arr[i].trim();
    if (s) out.push(s);
  }
  return out;
}

function syncVisualToRawJSON() {
  var p = collectEditFormPayload("edit", "");
  var ob = cloneJsonObj(editingBaseOutbound);
  ob.tag = "proxy";
  ob.protocol = (p.protocol === "hysteria2") ? "hysteria" : p.protocol;
  if (!ob.settings) ob.settings = {};
  if (p.protocol === "vless") {
    var u = { id: p.uuid, encryption: p.encryption || "none" };
    if (p.flow) u.flow = p.flow;
    ob.settings = { vnext: [{ address: p.address, port: p.port, users: [u] }] };
  } else if (p.protocol === "vmess") {
    ob.settings = { vnext: [{ address: p.address, port: p.port, users: [{ id: p.uuid, alterId: p.alter_id, security: p.vmess_security || "auto" }] }] };
  } else if (p.protocol === "trojan") {
    ob.settings = { servers: [{ address: p.address, port: p.port, password: p.password }] };
  } else if (p.protocol === "shadowsocks") {
    ob.settings = { servers: [{ address: p.address, port: p.port, method: p.ss_method || "aes-256-gcm", password: p.password }] };
  } else if (p.protocol === "hysteria2") {
    ob.settings = { version: 2, address: p.address, port: p.port };
  } else if (p.protocol === "wireguard") {
    var epHost = (p.address && p.address.indexOf(":") !== -1 && p.address.charAt(0) !== "[") ? ("[" + p.address + "]") : p.address;
    var wgPeer = { endpoint: epHost + ":" + p.port, publicKey: p.wg_public_key };
    if (p.wg_pre_shared_key) wgPeer.preSharedKey = p.wg_pre_shared_key;
    var wgAllowed = parseSplitListJS(p.wg_allowed_ips);
    if (wgAllowed.length) wgPeer.allowedIPs = wgAllowed;
    if (p.wg_keep_alive > 0) wgPeer.keepAlive = p.wg_keep_alive;
    var wgSet = { secretKey: p.wg_secret_key, noKernelTun: !!p.wg_no_kernel_tun, peers: [wgPeer] };
    var wgAddrs = parseSplitListJS(p.wg_local_address);
    if (wgAddrs.length) wgSet.address = wgAddrs;
    if (p.wg_mtu > 0) wgSet.mtu = p.wg_mtu;
    if (p.wg_reserved) {
      var resParts = parseSplitListJS(p.wg_reserved);
      if (resParts.length === 3) {
        wgSet.reserved = [parseInt(resParts[0], 10) || 0, parseInt(resParts[1], 10) || 0, parseInt(resParts[2], 10) || 0];
      } else if (/^[0-9a-fA-F]{6}$/.test(p.wg_reserved)) {
        wgSet.reserved = [
          parseInt(p.wg_reserved.substring(0, 2), 16),
          parseInt(p.wg_reserved.substring(2, 4), 16),
          parseInt(p.wg_reserved.substring(4, 6), 16)
        ];
      }
    }
    ob.settings = wgSet;
  }
  var origSS = ob.streamSettings || {};
  var ss = {};
  if (origSS.sockopt) ss.sockopt = origSS.sockopt;
  if (p.protocol === "wireguard") {
    if (ss.sockopt) { ob.streamSettings = ss; } else { delete ob.streamSettings; }
  } else if (p.protocol === "hysteria2") {
    ss.network = "hysteria";
    ss.security = "tls";
    var alpnRaw = p.alpn ? p.alpn.split(",") : ["h3"];
    var alpnArr = [];
    for (var i = 0; i < alpnRaw.length; i++) {
      var trimmedAlpn = alpnRaw[i].trim();
      if (trimmedAlpn) alpnArr.push(trimmedAlpn);
    }
    if (!alpnArr.length) alpnArr = ["h3"];
    ss.tlsSettings = { serverName: p.sni || p.address, alpn: alpnArr, allowInsecure: !!p.allow_insecure, fingerprint: p.fp || "chrome" };
    if (p.pinned_sha256) ss.tlsSettings.pinnedPeerCertificateSha256 = p.pinned_sha256;
    ss.hysteriaSettings = { version: 2, auth: p.password, udpIdleTimeout: 60 };
    if (p.hy_up) ss.hysteriaSettings.up = p.hy_up;
    if (p.hy_down) ss.hysteriaSettings.down = p.hy_down;
    if (p.obfs_type && p.obfs_password) {
      var mObj = [{ type: p.obfs_type, settings: { password: p.obfs_password } }];
      ss.finalmask = { udp: mObj };
      ss.udpmasks = mObj;
    }
    ob.streamSettings = ss;
  } else if (!(p.protocol === "shadowsocks" && p.network === "tcp" && p.security === "none" && p.tcp_header_type !== "http")) {
    ss.network = p.network || "tcp";
    if (ss.network === "tcp" && p.tcp_header_type === "http") {
      var reqHdr = { version: "1.1", method: "GET", path: [p.path || "/"] };
      if (p.host) reqHdr.headers = { Host: [p.host] };
      ss.tcpSettings = { header: { type: "http", request: reqHdr } };
    } else if (p.network === "ws") {
      ss.wsSettings = { path: p.path || "/" };
      if (p.host) { ss.wsSettings.host = p.host; ss.wsSettings.headers = { Host: p.host }; }
    } else if (p.network === "xhttp") {
      ss.xhttpSettings = (origSS.xhttpSettings && typeof origSS.xhttpSettings === "object") ? cloneJsonObj(origSS.xhttpSettings) : {};
      ss.xhttpSettings.path = p.path || "/";
      if (p.host) { ss.xhttpSettings.host = p.host; } else { delete ss.xhttpSettings.host; }
      if (p.xhttp_mode) { ss.xhttpSettings.mode = p.xhttp_mode; } else { delete ss.xhttpSettings.mode; }
    } else if (p.network === "httpupgrade") {
      ss.httpupgradeSettings = { path: p.path || "/" };
      if (p.host) ss.httpupgradeSettings.host = p.host;
    } else if (p.network === "grpc") {
      ss.grpcSettings = { serviceName: p.service_name || "" };
      if (p.grpc_multi_mode) ss.grpcSettings.multiMode = true;
      if (p.grpc_authority) ss.grpcSettings.authority = p.grpc_authority;
    } else if (p.network === "kcp") {
      ss.kcpSettings = {};
      if (p.kcp_header_type && p.kcp_header_type !== "none") ss.kcpSettings.header = { type: p.kcp_header_type };
      if (p.kcp_seed) ss.kcpSettings.seed = p.kcp_seed;
    }
    if (p.security === "tls") {
      ss.security = "tls";
      ss.tlsSettings = {};
      if (p.sni) ss.tlsSettings.serverName = p.sni;
      if (p.fp) ss.tlsSettings.fingerprint = p.fp;
      if (p.alpn) {
        var alRaw = p.alpn.split(",");
        var al = [];
        for (var j = 0; j < alRaw.length; j++) {
          var tAl = alRaw[j].trim();
          if (tAl) al.push(tAl);
        }
        if (al.length) ss.tlsSettings.alpn = al;
      }
      if (p.allow_insecure) ss.tlsSettings.allowInsecure = true;
      if (p.pinned_sha256) ss.tlsSettings.pinnedPeerCertificateSha256 = p.pinned_sha256;
    } else if (p.security === "reality") {
      ss.security = "reality";
      ss.realitySettings = { serverName: p.sni, fingerprint: p.fp || "chrome", publicKey: p.pbk, shortId: p.sid, spiderX: p.spx };
    }
    ob.streamSettings = ss;
  } else {
    delete ob.streamSettings;
  }
  var dsSock = p.sockopt_domain_strategy || "";
  if (dsSock) {
    if (!ob.streamSettings || typeof ob.streamSettings !== "object") ob.streamSettings = {};
    if (!ob.streamSettings.sockopt || typeof ob.streamSettings.sockopt !== "object") ob.streamSettings.sockopt = {};
    ob.streamSettings.sockopt.domainStrategy = dsSock;
  } else if (ob.streamSettings && ob.streamSettings.sockopt) {
    delete ob.streamSettings.sockopt.domainStrategy;
    var hasSockKeys = false;
    for (var sk in ob.streamSettings.sockopt) {
      if (ob.streamSettings.sockopt.hasOwnProperty(sk)) { hasSockKeys = true; break; }
    }
    if (!hasSockKeys) delete ob.streamSettings.sockopt;
    var hasSSKeys = false;
    for (var ssk in ob.streamSettings) {
      if (ob.streamSettings.hasOwnProperty(ssk)) { hasSSKeys = true; break; }
    }
    if (!hasSSKeys) delete ob.streamSettings;
  }
  document.getElementById("editNodeRawJSON").value = JSON.stringify(ob, null, 2);
}

function setEditTab(tab) {
  showEditModalErr("");
  if (currentEditTab === "visual" && tab === "json") {
    syncVisualToRawJSON();
  } else if (currentEditTab === "json" && tab === "visual") {
    try {
      var parsedOb = JSON.parse(document.getElementById("editNodeRawJSON").value);
      var tmpNode = {
        id: document.getElementById("editNodeId").value,
        name: document.getElementById("editNodeName").value,
        protocol: normProtoUI(parsedOb.protocol),
        outbound: parsedOb
      };
      populateEditModalFromNode(tmpNode, document.getElementById("editNodeIsNew").value === "1");
    } catch (e) {
      showEditModalErr("Invalid Raw Outbound JSON: " + e.message);
      return;
    }
  }
  currentEditTab = tab;
  var names = ["visual", "json", "uri"];
  for (var i = 0; i < names.length; i++) {
    var k = names[i];
    var tEl = document.getElementById("editTab-" + k);
    if (tEl) tEl.className = (k === tab) ? "sub-tab active" : "sub-tab";
  }
  document.getElementById("editPaneVisual").className = (tab === "visual") ? "" : "hidden";
  document.getElementById("editPaneJson").className = (tab === "json") ? "" : "hidden";
  document.getElementById("editPaneUri").className = (tab === "uri") ? "" : "hidden";
}

function formatEditRawJSON() {
  showEditModalErr("");
  try {
    var obj = JSON.parse(document.getElementById("editNodeRawJSON").value);
    document.getElementById("editNodeRawJSON").value = JSON.stringify(obj, null, 2);
  } catch (e) {
    showEditModalErr("Invalid JSON: " + e.message);
  }
}

function loadEditURIIntoForm() {
  var uri = document.getElementById("editNodeURI").value;
  if (!uri || !uri.trim()) {
    showEditModalErr("Paste a share URI first.");
    return;
  }
  showEditModalErr("");
  req("POST", "/api/nodes", { action: "parse_uri", uri: uri }, function (code, text) {
    if (code === 200) {
      var res = JSON.parse(text);
      var parsed = res.node;
      var curId = document.getElementById("editNodeId").value;
      var isNew = (document.getElementById("editNodeIsNew").value === "1");
      parsed.id = curId;
      populateEditModalFromNode(parsed, isNew);
      setEditTab("visual");
      showMsg("URI loaded into editor.");
    } else {
      var err = text;
      try { err = JSON.parse(text).error || text; } catch (e) { }
      showEditModalErr("URI parse error: " + err);
    }
  });
}

function generateExportURI() {
  showEditModalErr("");
  var id = document.getElementById("editNodeId").value;
  var payload = { action: "export_uri", id: id };
  if (currentEditTab === "json") {
    try {
      payload.outbound = JSON.parse(document.getElementById("editNodeRawJSON").value);
      payload.name = document.getElementById("editNodeName").value;
      payload.protocol = document.getElementById("editNodeProtocol").value;
      delete payload.id;
    } catch (e) {
      showEditModalErr("Invalid JSON: " + e.message);
      return;
    }
  } else if (!id) {
    syncVisualToRawJSON();
    try {
      payload.outbound = JSON.parse(document.getElementById("editNodeRawJSON").value);
      payload.name = document.getElementById("editNodeName").value;
      payload.protocol = document.getElementById("editNodeProtocol").value;
    } catch (e) { }
  }
  req("POST", "/api/nodes", payload, function (code, text) {
    if (code === 200) {
      var res = JSON.parse(text);
      document.getElementById("editNodeExportURI").value = res.uri || "";
    } else {
      var err = text;
      try { err = JSON.parse(text).error || text; } catch (e) { }
      showEditModalErr("Export URI error: " + err);
    }
  });
}

function copyExportURI() {
  var inp = document.getElementById("editNodeExportURI");
  if (!inp || !inp.value) {
    generateExportURI();
    return;
  }
  inp.select();
  try { document.execCommand("copy"); showMsg("Share URI copied."); } catch (e) { }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(inp.value);
    showMsg("Share URI copied.");
  }
}

function openCreateNode() {
  var blank = {
    id: "",
    name: "",
    protocol: "vless",
    address: "",
    port: 443,
    outbound: {
      tag: "proxy",
      protocol: "vless",
      settings: { vnext: [{ address: "", port: 443, users: [{ id: "", encryption: "none" }] }] },
      streamSettings: { network: "tcp" }
    }
  };
  currentEditTab = "visual";
  populateEditModalFromNode(blank, true);
  setEditTab("visual");
  var m = document.getElementById("nodeEditModal");
  m.className = "modal-bg";
  m.style.display = "flex";
}

function openEditNode(id) {
  var node = null;
  for (var i = 0; i < cachedNodes.length; i++) {
    if (cachedNodes[i].id === id) { node = cachedNodes[i]; break; }
  }
  if (!node) return;
  currentEditTab = "visual";
  populateEditModalFromNode(node, false);
  setEditTab("visual");
  var m = document.getElementById("nodeEditModal");
  m.className = "modal-bg";
  m.style.display = "flex";
}

function closeEditNode() {
  var m = document.getElementById("nodeEditModal");
  m.className = "modal-bg hidden";
  m.style.display = "none";
}

function saveEditNode() {
  showEditModalErr("");
  var id = document.getElementById("editNodeId").value;
  var isNew = (document.getElementById("editNodeIsNew").value === "1");
  var uri = document.getElementById("editNodeURI").value;
  var name = document.getElementById("editNodeName").value;
  var actionName = isNew ? "create" : "edit";
  var body;

  if (uri && uri.trim()) {
    body = { action: actionName, id: id, name: name, uri: uri.trim() };
  } else if (currentEditTab === "json") {
    var parsedOb;
    try {
      parsedOb = JSON.parse(document.getElementById("editNodeRawJSON").value);
    } catch (e) {
      showEditModalErr("Invalid Raw Outbound JSON: " + e.message);
      return;
    }
    body = { action: actionName, id: id, name: name, outbound: parsedOb };
  } else {
    body = collectEditFormPayload(actionName, id);
  }

  showMsg(isNew ? "Creating node..." : "Saving node changes...");
  req("POST", "/api/nodes", body, function (code, text) {
    if (code === 200) {
      closeEditNode();
      showMsg(isNew ? "Node created successfully." : "Node updated successfully.");
      refreshStatus();
    } else {
      var err = text;
      try { err = JSON.parse(text).error || text; } catch (e) { }
      showEditModalErr(err);
      showMsg("Error: " + err);
    }
  });
}

function duplicateEditNode() {
  showEditModalErr("");
  var name = document.getElementById("editNodeName").value || "Node";
  var body;
  if (currentEditTab === "json") {
    try {
      body = { action: "create", name: name + " (Copy)", outbound: JSON.parse(document.getElementById("editNodeRawJSON").value) };
    } catch (e) {
      showEditModalErr("Invalid Raw Outbound JSON: " + e.message);
      return;
    }
  } else {
    body = collectEditFormPayload("create", "");
    body.name = name + " (Copy)";
  }
  req("POST", "/api/nodes", body, function (code, text) {
    if (code === 200) {
      closeEditNode();
      showMsg("Duplicated node created.");
      refreshStatus();
    } else {
      var err = text;
      try { err = JSON.parse(text).error || text; } catch (e) { }
      showEditModalErr(err);
    }
  });
}

function resetTrafficCounters() {
  req("POST", "/api/traffic", { action: "reset" }, function (code) {
    if (code === 200) {
      showMsg("Traffic session counters reset.");
      refreshStatus();
    }
  });
}

var cachedClientsSnap = { interfaces: [], clients: [], hotspot_count: 0, usb_count: 0, total_count: 0, scanned_at: "" };
var clientFilterMode = "all";

function setClientFilter(mode) {
  clientFilterMode = mode || "all";
  var tabs = ["all", "hotspot", "usb"];
  for (var i = 0; i < tabs.length; i++) {
    var b = document.getElementById("clientFilter-" + tabs[i]);
    if (b) b.className = (tabs[i] === clientFilterMode) ? "seg-btn active" : "seg-btn";
  }
  renderClients();
}

function loadClients() {
  req("GET", "/api/clients", null, function (code, text) {
    if (code === 200) {
      try {
        cachedClientsSnap = JSON.parse(text) || cachedClientsSnap;
      } catch (e) { }
      renderClients();
    }
  });
}

function renderClients() {
  var snap = cachedClientsSnap || {};
  var totalEl = document.getElementById("clientsTotalCount");
  var hotEl = document.getElementById("clientsHotspotCount");
  var usbEl = document.getElementById("clientsUsbCount");
  var badgeEl = document.getElementById("settingsClientsVal");
  var listEl = document.getElementById("clientsList");
  if (totalEl) totalEl.textContent = String(snap.total_count || 0);
  if (hotEl) hotEl.textContent = String(snap.hotspot_count || 0);
  if (usbEl) usbEl.textContent = String(snap.usb_count || 0);
  if (badgeEl) badgeEl.textContent = String(snap.total_count || 0);
  if (!listEl) return;

  var all = snap.clients || [];
  var filtered = [];
  for (var i = 0; i < all.length; i++) {
    if (clientFilterMode === "all" || all[i].type === clientFilterMode) {
      filtered.push(all[i]);
    }
  }
  if (!filtered.length) {
    listEl.innerHTML = '<div class="small" style="padding:14px">No ' +
      (clientFilterMode === "all" ? "tethered" : esc(clientFilterMode)) +
      ' devices detected. Enable Wi-Fi hotspot or USB tethering to inspect connected clients.</div>';
    return;
  }
  var html = "";
  for (var j = 0; j < filtered.length; j++) {
    var c = filtered[j];
    var title = c.hostname || c.ip || "Unknown device";
    var badge = (c.type === "usb") ? "USB" : "HOTSPOT";
    var statusLabel = c.status || c.state || "Active";
    html += '<div class="ns-row ns-row-static">' +
      '<span class="ns-copy"><b>' + esc(title) + ' <span class="badge">' + esc(badge) + '</span></b>' +
      '<span>' + esc(c.ip || "--") + (c.mac ? (' &middot; ' + esc(c.mac)) : '') +
      (c.interface ? (' &middot; ' + esc(c.interface)) : '') + '</span></span>' +
      '<span class="ns-end"><span class="ns-val">' + esc(statusLabel) + '</span></span>' +
      '</div>';
  }
  listEl.innerHTML = html;
}

var sseSource = null;
var sseConnected = false;
var sseRetryMs = 2000;
var sseReconnectTimer = null;

function connectSSE() {
  if (typeof EventSource === "undefined") return;
  if (sseReconnectTimer) { clearTimeout(sseReconnectTimer); sseReconnectTimer = null; }
  if (sseSource) {
    try { sseSource.close(); } catch (e) { }
    sseSource = null;
  }
  try {
    sseSource = new EventSource("/api/events");
  } catch (e) {
    return;
  }
  sseSource.onopen = function () {
    sseConnected = true;
    sseRetryMs = 2000;
    schedulePoll();
  };
  sseSource.addEventListener("status", function (ev) {
    try {
      applyStatusData(JSON.parse(ev.data));
    } catch (e) { }
  });
  sseSource.addEventListener("traffic", function (ev) {
    try {
      var tr = JSON.parse(ev.data);
      if (currentStatusData) currentStatusData.traffic = tr;
      applyTrafficData(tr);
    } catch (e) { }
  });
  sseSource.addEventListener("nodes", function (ev) {
    try {
      var payload = JSON.parse(ev.data);
      if (payload && Array.isArray(payload.nodes)) {
        cachedNodes = payload.nodes;
        if (typeof payload.active_node === "string") lastActiveNodeId = payload.active_node;
        if (Array.isArray(payload.favorite_keys) && currentStatusData) {
          currentStatusData.favorite_keys = payload.favorite_keys;
        }
        pruneBulkSelection();
        updateServerMoreCounts();
        renderNodeFilterStrip();
        renderNodes(cachedNodes, lastActiveNodeId);
        var act = null;
        for (var i = 0; i < cachedNodes.length; i++) {
          if (cachedNodes[i].id === lastActiveNodeId) { act = cachedNodes[i]; break; }
        }
        updateActiveNodeCard(act, cachedNodes.length, cachedSubs.length);
      }
    } catch (e) { }
  });
  sseSource.addEventListener("log", function (ev) {
    var curTab = document.body.getAttribute("data-tab") || "status";
    if (curTab !== "logs") return;
    var box = document.getElementById("logBox");
    if (!box) return;
    var line = "";
    try {
      var p = JSON.parse(ev.data);
      line = (p && typeof p.line === "string") ? p.line : String(ev.data || "");
    } catch (e) {
      line = String(ev.data || "");
    }
    if (!line) return;
    if (box.textContent === "(No log lines recorded yet)") box.textContent = "";
    var nearBottom = (box.scrollHeight - box.scrollTop - box.clientHeight) < 60;
    box.appendChild(document.createTextNode((box.textContent ? "\n" : "") + line));
    if (nearBottom) box.scrollTop = box.scrollHeight;
  });
  sseSource.onerror = function () {
    sseConnected = false;
    try { sseSource.close(); } catch (e) { }
    sseSource = null;
    schedulePoll();
    if (!document.hidden) {
      var delay = sseRetryMs;
      sseRetryMs = Math.min(10000, Math.round(sseRetryMs * 1.6));
      sseReconnectTimer = setTimeout(connectSSE, delay);
    }
  };
}

var pollTimer = null;
function schedulePoll() {
  if (pollTimer) clearTimeout(pollTimer);
  var curTab = document.body.getAttribute("data-tab") || "status";
  var liveFast = (curTab === "status" || curTab === "sys" || curTab === "clients");
  var delay = document.hidden ? 30000 : (sseConnected ? 12000 : (liveFast ? 2000 : 4000));
  pollTimer = setTimeout(function () {
    refreshStatus();
    if (curTab === "logs" && !sseConnected) { loadLogs(); }
    if (curTab === "clients") { loadClients(); }
    if (curTab === "sys") { loadUsage(); }
    schedulePoll();
  }, delay);
}

document.addEventListener("visibilitychange", function () {
  if (!document.hidden) {
    var curTab = document.body.getAttribute("data-tab") || "status";
    refreshStatus();
    if (curTab === "logs") { loadLogs(); }
    if (curTab === "clients") { loadClients(); }
    if (curTab === "sys") { loadUsage(); }
    if (!sseConnected) connectSSE();
  }
  schedulePoll();
});

window.addEventListener("keydown", function (e) {
  if (e.key === "Escape") {
    closeEditNode();
    closeQrModal();
    closeAppPicker();
    closePingSheet();
    closeConfirmDeleteNodes();
    closeNodeErrorSheet();
    closePickerSheet();
    closeHeaderPopovers();
  }
});

// ====================================================================
// v1.2.0 Offline ISO-18004 QR SVG Encoder (ECC Level L, Versions 1..20)
// ====================================================================
var QR_EXP = new Array(256);
var QR_LOG = new Array(256);
(function initQrGalois() {
  var x = 1;
  for (var i = 0; i < 255; i++) {
    QR_EXP[i] = x;
    QR_LOG[x] = i;
    x = x << 1;
    if (x & 0x100) x ^= 0x11d;
  }
  QR_EXP[255] = QR_EXP[0];
})();

function qrGfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return QR_EXP[(QR_LOG[a] + QR_LOG[b]) % 255];
}

function qrRsGeneratorPoly(ecLen) {
  var g = [1];
  for (var i = 0; i < ecLen; i++) {
    var next = new Array(g.length + 1);
    for (var k = 0; k < next.length; k++) next[k] = 0;
    var factor = QR_EXP[i];
    for (var j = 0; j < g.length; j++) {
      next[j] ^= g[j];
      next[j + 1] ^= qrGfMul(g[j], factor);
    }
    g = next;
  }
  return g;
}

function qrRsEncode(data, ecLen) {
  var gen = qrRsGeneratorPoly(ecLen);
  var res = data.slice();
  for (var z = 0; z < ecLen; z++) res.push(0);
  for (var i = 0; i < data.length; i++) {
    var coef = res[i];
    if (coef !== 0) {
      for (var j = 0; j < gen.length; j++) {
        res[i + j] ^= qrGfMul(gen[j], coef);
      }
    }
  }
  return res.slice(data.length);
}

// Version specs for ECC-L: [dataCW, ecPerBlock, g1Count, g1DataCW, g2Count, g2DataCW]
var QR_L_SPECS = [
  null,
  [19, 7, 1, 19, 0, 0],
  [34, 10, 1, 34, 0, 0],
  [55, 15, 1, 55, 0, 0],
  [80, 20, 1, 80, 0, 0],
  [108, 26, 1, 108, 0, 0],
  [136, 18, 2, 68, 0, 0],
  [156, 20, 2, 78, 0, 0],
  [194, 24, 2, 97, 0, 0],
  [232, 30, 2, 116, 0, 0],
  [274, 18, 2, 68, 2, 69],
  [324, 20, 4, 81, 0, 0],
  [370, 24, 2, 92, 2, 93],
  [428, 26, 4, 107, 0, 0],
  [461, 30, 3, 115, 1, 116],
  [523, 22, 5, 87, 1, 88],
  [589, 24, 5, 98, 1, 99],
  [647, 28, 1, 107, 5, 108],
  [721, 30, 5, 120, 1, 121],
  [795, 28, 3, 113, 4, 114],
  [861, 28, 3, 107, 5, 108]
];

var QR_ALIGN_POS = [
  null,
  [],
  [6, 18],
  [6, 22],
  [6, 26],
  [6, 30],
  [6, 34],
  [6, 22, 38],
  [6, 24, 42],
  [6, 26, 46],
  [6, 28, 50],
  [6, 30, 54],
  [6, 32, 58],
  [6, 34, 62],
  [6, 26, 46, 66],
  [6, 26, 48, 70],
  [6, 26, 50, 74],
  [6, 30, 54, 78],
  [6, 30, 56, 82],
  [6, 30, 58, 86],
  [6, 34, 62, 90]
];

function qrBchDigit(data) {
  var d = 0;
  while (data !== 0) { d++; data >>>= 1; }
  return d;
}

function qrEncodeBchFormat(maskId) {
  // ECC Level L = 01 (bits: 01xxx)
  var data = (1 << 3) | (maskId & 7);
  var d = data << 10;
  var g15 = (1 << 10) | (1 << 8) | (1 << 5) | (1 << 4) | (1 << 2) | (1 << 1) | 1;
  while (qrBchDigit(d) - qrBchDigit(g15) >= 0) {
    d ^= (g15 << (qrBchDigit(d) - qrBchDigit(g15)));
  }
  return ((data << 10) | d) ^ 0x5412;
}

function qrEncodeBchVersion(ver) {
  var d = ver << 12;
  var g18 = 0x1f25;
  while (qrBchDigit(d) - qrBchDigit(g18) >= 0) {
    d ^= (g18 << (qrBchDigit(d) - qrBchDigit(g18)));
  }
  return (ver << 12) | d;
}

function qrBuildMatrix(text) {
  var utf8 = unescape(encodeURIComponent(String(text || "")));
  var bytes = [];
  for (var i = 0; i < utf8.length; i++) {
    bytes.push(utf8.charCodeAt(i) & 0xff);
  }

  var ver = 0;
  for (var v = 1; v < QR_L_SPECS.length; v++) {
    var countBits = (v < 10) ? 8 : 16;
    var bitCap = QR_L_SPECS[v][0] * 8;
    if (4 + countBits + bytes.length * 8 <= bitCap) {
      ver = v;
      break;
    }
  }
  if (!ver) return null;

  var spec = QR_L_SPECS[ver];
  var dataCWCount = spec[0];
  var ecLen = spec[1];
  var g1Count = spec[2], g1Data = spec[3];
  var g2Count = spec[4], g2Data = spec[5];

  var bits = [];
  function pushBits(val, len) {
    for (var k = len - 1; k >= 0; k--) bits.push((val >>> k) & 1);
  }
  pushBits(4, 4); // Byte mode
  pushBits(bytes.length, ver < 10 ? 8 : 16);
  for (var bi = 0; bi < bytes.length; bi++) pushBits(bytes[bi], 8);

  var maxDataBits = dataCWCount * 8;
  var termLen = Math.min(4, maxDataBits - bits.length);
  pushBits(0, termLen);
  while (bits.length % 8 !== 0) bits.push(0);

  var dataCWs = [];
  for (var p = 0; p < bits.length; p += 8) {
    var b = 0;
    for (var q = 0; q < 8; q++) b = (b << 1) | bits[p + q];
    dataCWs.push(b);
  }
  var padIdx = 0;
  while (dataCWs.length < dataCWCount) {
    dataCWs.push((padIdx % 2 === 0) ? 0xec : 0x11);
    padIdx++;
  }

  var blocks = [];
  var ecBlocks = [];
  var offset = 0;
  var maxBlockData = Math.max(g1Data, g2Data);
  for (var b1 = 0; b1 < g1Count; b1++) {
    var blk1 = dataCWs.slice(offset, offset + g1Data);
    offset += g1Data;
    blocks.push(blk1);
    ecBlocks.push(qrRsEncode(blk1, ecLen));
  }
  for (var b2 = 0; b2 < g2Count; b2++) {
    var blk2 = dataCWs.slice(offset, offset + g2Data);
    offset += g2Data;
    blocks.push(blk2);
    ecBlocks.push(qrRsEncode(blk2, ecLen));
  }

  var finalBytes = [];
  for (var col = 0; col < maxBlockData; col++) {
    for (var r1 = 0; r1 < blocks.length; r1++) {
      if (col < blocks[r1].length) finalBytes.push(blocks[r1][col]);
    }
  }
  for (var ecol = 0; ecol < ecLen; ecol++) {
    for (var r2 = 0; r2 < ecBlocks.length; r2++) {
      finalBytes.push(ecBlocks[r2][ecol]);
    }
  }

  var size = ver * 4 + 17;
  var bestMat = null;
  var bestScore = 1e9;

  function makeBaseGrid() {
    var m = new Array(size);
    var reserved = new Array(size);
    for (var r = 0; r < size; r++) {
      m[r] = new Array(size);
      reserved[r] = new Array(size);
      for (var c = 0; c < size; c++) { m[r][c] = false; reserved[r][c] = false; }
    }
    function setFunc(r, c, val) {
      if (r >= 0 && r < size && c >= 0 && c < size) {
        m[r][c] = val;
        reserved[r][c] = true;
      }
    }
    function drawFinder(top, left) {
      for (var dr = -1; dr <= 7; dr++) {
        for (var dc = -1; dc <= 7; dc++) {
          var rr = top + dr, cc = left + dc;
          if (rr < 0 || rr >= size || cc < 0 || cc >= size) continue;
          var inOuter = (dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6);
          var onBorder = (dr === 0 || dr === 6 || dc === 0 || dc === 6);
          var inCenter = (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4);
          setFunc(rr, cc, inOuter && (onBorder || inCenter));
        }
      }
    }
    drawFinder(0, 0);
    drawFinder(0, size - 7);
    drawFinder(size - 7, 0);

    var align = QR_ALIGN_POS[ver] || [];
    for (var ai = 0; ai < align.length; ai++) {
      for (var aj = 0; aj < align.length; aj++) {
        var ar = align[ai], ac = align[aj];
        if (reserved[ar][ac]) continue;
        for (var dr2 = -2; dr2 <= 2; dr2++) {
          for (var dc2 = -2; dc2 <= 2; dc2++) {
            var dark = (Math.abs(dr2) === 2 || Math.abs(dc2) === 2 || (dr2 === 0 && dc2 === 0));
            setFunc(ar + dr2, ac + dc2, dark);
          }
        }
      }
    }

    for (var t = 8; t < size - 8; t++) {
      if (!reserved[6][t]) setFunc(6, t, t % 2 === 0);
      if (!reserved[t][6]) setFunc(t, 6, t % 2 === 0);
    }
    setFunc(size - 8, 8, true);

    // Reserve format info strips
    for (var f = 0; f < 9; f++) {
      if (!reserved[8][f]) reserved[8][f] = true;
      if (!reserved[f][8]) reserved[f][8] = true;
    }
    for (var f2 = 0; f2 < 8; f2++) {
      reserved[8][size - 1 - f2] = true;
      if (f2 < 7) reserved[size - 1 - f2][8] = true;
    }

    // Reserve & encode Version info for V7+
    if (ver >= 7) {
      var vBits = qrEncodeBchVersion(ver);
      for (var vi = 0; vi < 18; vi++) {
        var mod = ((vBits >>> vi) & 1) === 1;
        var row = Math.floor(vi / 3);
        var colV = (vi % 3) + size - 11;
        setFunc(row, colV, mod);
        setFunc(colV, row, mod);
      }
    }

    // Place data bits in zig-zag order
    var bitStream = [];
    for (var si = 0; si < finalBytes.length; si++) {
      for (var sb = 7; sb >= 0; sb--) bitStream.push((finalBytes[si] >>> sb) & 1);
    }
    var bitIdx = 0;
    var dir = -1;
    var cPos = size - 1;
    while (cPos > 0) {
      if (cPos === 6) cPos--;
      for (var step = 0; step < size; step++) {
        var rPos = (dir === -1) ? (size - 1 - step) : step;
        for (var sub = 0; sub < 2; sub++) {
          var cc2 = cPos - sub;
          if (!reserved[rPos][cc2]) {
            var bitVal = (bitIdx < bitStream.length) ? (bitStream[bitIdx++] === 1) : false;
            m[rPos][cc2] = bitVal;
          }
        }
      }
      dir = -dir;
      cPos -= 2;
    }
    return { m: m, reserved: reserved };
  }

  function maskFn(id, r, c) {
    switch (id) {
      case 0: return (r + c) % 2 === 0;
      case 1: return r % 2 === 0;
      case 2: return c % 3 === 0;
      case 3: return (r + c) % 3 === 0;
      case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
      case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
      case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
      case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    }
    return false;
  }

  function applyFormat(m, maskId) {
    var fmt = qrEncodeBchFormat(maskId);
    for (var i = 0; i < 15; i++) {
      var mod = ((fmt >>> i) & 1) === 1;
      if (i < 6) m[i][8] = mod;
      else if (i < 8) m[i + 1][8] = mod;
      else m[size - 15 + i][8] = mod;

      if (i < 8) m[8][size - i - 1] = mod;
      else if (i < 9) m[8][15 - i] = mod;
      else m[8][15 - i - 1] = mod;
    }
  }

  function calcPenalty(m) {
    var score = 0;
    // N1: 5+ consecutive same color in rows and cols
    for (var r = 0; r < size; r++) {
      var run = 1;
      for (var c = 1; c < size; c++) {
        if (m[r][c] === m[r][c - 1]) { run++; if (run === 5) score += 3; else if (run > 5) score += 1; }
        else run = 1;
      }
    }
    for (var c2 = 0; c2 < size; c2++) {
      var runC = 1;
      for (var r2 = 1; r2 < size; r2++) {
        if (m[r2][c2] === m[r2 - 1][c2]) { runC++; if (runC === 5) score += 3; else if (runC > 5) score += 1; }
        else runC = 1;
      }
    }
    // N2: 2x2 blocks
    for (var r3 = 0; r3 < size - 1; r3++) {
      for (var c3 = 0; c3 < size - 1; c3++) {
        var v0 = m[r3][c3];
        if (v0 === m[r3 + 1][c3] && v0 === m[r3][c3 + 1] && v0 === m[r3 + 1][c3 + 1]) score += 3;
      }
    }
    // N4: dark ratio deviation
    var darkCount = 0;
    for (var r4 = 0; r4 < size; r4++) {
      for (var c4 = 0; c4 < size; c4++) if (m[r4][c4]) darkCount++;
    }
    var pct = (darkCount * 100) / (size * size);
    score += Math.floor(Math.abs(pct - 50) / 5) * 10;
    return score;
  }

  var base = makeBaseGrid();
  for (var mid = 0; mid < 8; mid++) {
    var grid = new Array(size);
    for (var rr = 0; rr < size; rr++) {
      grid[rr] = base.m[rr].slice();
      for (var cc = 0; cc < size; cc++) {
        if (!base.reserved[rr][cc] && maskFn(mid, rr, cc)) {
          grid[rr][cc] = !grid[rr][cc];
        }
      }
    }
    applyFormat(grid, mid);
    var sc = calcPenalty(grid);
    if (sc < bestScore) {
      bestScore = sc;
      bestMat = grid;
    }
  }
  return bestMat;
}

function generateQrSvg(text) {
  var mat = qrBuildMatrix(text);
  if (!mat) return "";
  var n = mat.length;
  var quiet = 4;
  var dim = n + quiet * 2;
  var parts = [];
  for (var r = 0; r < n; r++) {
    for (var c = 0; c < n; c++) {
      if (mat[r][c]) {
        parts.push("M" + (c + quiet) + "," + (r + quiet) + "h1v1h-1z");
      }
    }
  }
  return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + dim + ' ' + dim + '" shape-rendering="crispEdges">' +
    '<rect width="' + dim + '" height="' + dim + '" fill="#ffffff"/>' +
    '<path d="' + parts.join("") + '" fill="#000000"/>' +
    '</svg>';
}

// ====================================================================
// v1.2.0 QR Share Modal Handlers
// ====================================================================
function openQrModal(title, uri) {
  var m = document.getElementById("qrModal");
  var titleEl = document.getElementById("qrModalTitle");
  var svgWrap = document.getElementById("qrSvgWrap");
  var uriEl = document.getElementById("qrUriText");
  if (!m) return;
  if (titleEl) titleEl.textContent = title ? ("QR · " + title) : "Share Server QR";
  if (uriEl) uriEl.value = uri || "";
  if (svgWrap) {
    var svg = uri ? generateQrSvg(uri) : "";
    if (svg) {
      svgWrap.innerHTML = svg;
    } else {
      svgWrap.innerHTML = '<div class="small" style="color:#111;text-align:center;padding:12px">URI too long for QR matrix. Use Copy URI below.</div>';
    }
  }
  m.className = "modal-bg";
  m.style.display = "flex";
}

function closeQrModal() {
  var m = document.getElementById("qrModal");
  if (!m) return;
  m.className = "modal-bg hidden";
  m.style.display = "none";
}

function copyQrModalUri() {
  var uriEl = document.getElementById("qrUriText");
  if (!uriEl || !uriEl.value) return;
  copyTextValue(uriEl.value, "Share URI copied.");
}

function openNodeQrModal(id) {
  var nodeName = "Server QR";
  for (var i = 0; i < cachedNodes.length; i++) {
    if (cachedNodes[i].id === id) {
      nodeName = cachedNodes[i].name || nodeName;
      break;
    }
  }
  req("POST", "/api/nodes", { action: "export_uri", id: id }, function (code, text) {
    if (code === 200) {
      try {
        var res = JSON.parse(text);
        if (res && res.uri) {
          openQrModal(nodeName, res.uri);
          return;
        }
      } catch (e) { }
    }
    var err = text;
    try { err = JSON.parse(text).error || text; } catch (e) { }
    showMsg("QR export error: " + err);
  });
}

function openEditNodeQrModal() {
  var name = (document.getElementById("editNodeName") && document.getElementById("editNodeName").value) || "Server QR";
  var expInp = document.getElementById("editNodeExportURI");
  if (expInp && expInp.value && expInp.value.trim()) {
    openQrModal(name, expInp.value.trim());
    return;
  }
  var id = (document.getElementById("editNodeId") && document.getElementById("editNodeId").value) || "";
  var payload = { action: "export_uri", id: id };
  if (currentEditTab === "json") {
    try {
      payload.outbound = JSON.parse(document.getElementById("editNodeRawJSON").value);
      payload.name = name;
      payload.protocol = document.getElementById("editNodeProtocol").value;
      delete payload.id;
    } catch (e) {
      showEditModalErr("Invalid JSON: " + e.message);
      return;
    }
  } else if (!id) {
    syncVisualToRawJSON();
    try {
      payload.outbound = JSON.parse(document.getElementById("editNodeRawJSON").value);
      payload.name = name;
      payload.protocol = document.getElementById("editNodeProtocol").value;
    } catch (e) { }
  }
  req("POST", "/api/nodes", payload, function (code, text) {
    if (code === 200) {
      try {
        var res = JSON.parse(text);
        if (expInp) expInp.value = res.uri || "";
        if (res && res.uri) {
          openQrModal(name, res.uri);
          return;
        }
      } catch (e) { }
    }
    var err = text;
    try { err = JSON.parse(text).error || text; } catch (e) { }
    showEditModalErr("Export QR error: " + err);
  });
}

// ====================================================================
// v1.2.0 Persistent Usage History & Session Analytics
// ====================================================================
function formatUsageDuration(sec) {
  var s = Math.max(0, Math.floor(Number(sec) || 0));
  if (s < 60) return s + "s";
  var m = Math.floor(s / 60);
  var remS = s % 60;
  if (m < 60) return m + "m " + remS + "s";
  var h = Math.floor(m / 60);
  return h + "h " + (m % 60) + "m";
}

function loadUsage() {
  req("GET", "/api/usage", null, function (code, text) {
    if (code === 200) {
      try {
        renderUsageSummary(JSON.parse(text));
      } catch (e) { }
    }
  });
}

function renderUsageSummary(u) {
  if (!u) return;
  var tRx = Number(u.today_rx) || 0, tTx = Number(u.today_tx) || 0;
  var wRx = Number(u.week_rx) || 0, wTx = Number(u.week_tx) || 0;
  var mRx = Number(u.month_rx) || 0, mTx = Number(u.month_tx) || 0;

  var setTxt = function (id, v) { var el = document.getElementById(id); if (el) el.textContent = v; };
  setTxt("usageTodayVal", formatTotalBytes(tRx + tTx));
  setTxt("usageTodaySplit", "↓ " + formatTotalBytes(tRx) + " · ↑ " + formatTotalBytes(tTx));
  setTxt("usageWeekVal", formatTotalBytes(wRx + wTx));
  setTxt("usageWeekSplit", "↓ " + formatTotalBytes(wRx) + " · ↑ " + formatTotalBytes(wTx));
  setTxt("usageMonthVal", formatTotalBytes(mRx + mTx));
  setTxt("usageMonthSplit", "↓ " + formatTotalBytes(mRx) + " · ↑ " + formatTotalBytes(mTx));

  var barsEl = document.getElementById("usageChartBars");
  if (barsEl) {
    var dailyMap = {};
    var dailyArr = Array.isArray(u.daily) ? u.daily : [];
    for (var i = 0; i < dailyArr.length; i++) {
      if (dailyArr[i] && dailyArr[i].date) dailyMap[dailyArr[i].date] = dailyArr[i];
    }
    var days = [];
    var maxDayBytes = 1;
    var now = new Date();
    for (var d = 13; d >= 0; d--) {
      var dt = new Date(now.getFullYear(), now.getMonth(), now.getDate() - d);
      var iso = dt.getFullYear() + "-" +
        (dt.getMonth() + 1 < 10 ? "0" : "") + (dt.getMonth() + 1) + "-" +
        (dt.getDate() < 10 ? "0" : "") + dt.getDate();
      var entry = dailyMap[iso] || { rx_bytes: 0, tx_bytes: 0 };
      var rxB = Number(entry.rx_bytes) || 0;
      var txB = Number(entry.tx_bytes) || 0;
      if (rxB + txB > maxDayBytes) maxDayBytes = rxB + txB;
      days.push({ label: iso.slice(8, 10), rx: rxB, tx: txB });
    }
    var barHtml = "";
    for (var bi = 0; bi < days.length; bi++) {
      var item = days[bi];
      var tot = item.rx + item.tx;
      var rxPct = tot > 0 ? Math.max(4, Math.round((item.rx / maxDayBytes) * 100)) : 0;
      var txPct = tot > 0 ? Math.max(4, Math.round((item.tx / maxDayBytes) * 100)) : 0;
      barHtml += '<div class="usage-bar-col" title="' + escAttr(item.label + ': ' + formatTotalBytes(tot)) + '">' +
        '<div class="usage-bar-track">' +
          (item.rx > 0 ? ('<div class="usage-bar-rx" style="height:' + rxPct + '%"></div>') : '') +
          (item.tx > 0 ? ('<div class="usage-bar-tx" style="height:' + txPct + '%"></div>') : '') +
        '</div>' +
        '<div class="usage-bar-day">' + esc(item.label) + '</div>' +
      '</div>';
    }
    barsEl.innerHTML = barHtml;
  }

  var sessEl = document.getElementById("usageSessionList");
  if (sessEl) {
    var sessions = Array.isArray(u.sessions) ? u.sessions : [];
    if (!sessions.length) {
      sessEl.innerHTML = '<div class="node-meta-mono" style="padding:8px">No recorded proxy sessions yet.</div>';
    } else {
      var sHtml = "";
      for (var si = 0; si < sessions.length && si < 20; si++) {
        var s = sessions[si];
        var when = s.started_at ? String(s.started_at).replace("T", " ").slice(0, 16) : "--";
        sHtml += '<div class="usage-session-row">' +
          '<div style="min-width:0">' +
            '<div style="font-weight:600;color:#fff;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' +
              esc(s.node_name || "Unknown Server") +
            '</div>' +
            '<div class="node-meta-mono">' +
              esc(when) + ' &middot; ' + esc((s.proxy_mode || "rule").toUpperCase()) +
              (s.stack ? ('/' + esc(s.stack)) : '') + ' &middot; ' + esc(formatUsageDuration(s.duration_sec)) +
            '</div>' +
          '</div>' +
          '<div class="node-meta-mono" style="text-align:right;white-space:nowrap">' +
            '↓ ' + esc(formatTotalBytes(s.rx_bytes || 0)) + '<br>' +
            '↑ ' + esc(formatTotalBytes(s.tx_bytes || 0)) +
          '</div>' +
        '</div>';
      }
      sessEl.innerHTML = sHtml;
    }
  }
}

function clearUsageHistory() {
  req("POST", "/api/usage", { action: "clear" }, function (code, text) {
    if (code === 200) {
      try {
        var res = JSON.parse(text);
        if (res && res.summary) {
          renderUsageSummary(res.summary);
        } else {
          loadUsage();
        }
      } catch (e) {
        loadUsage();
      }
      showMsg("Usage history cleared.");
    } else {
      showMsg("Failed to clear usage history.");
    }
  });
}

refreshStatus();
connectSSE();
schedulePoll();

