// FamilyLinux browser extension (docs/browser-extension.md, spike).
//
// Tells the FamilyLinux agent, through the native messaging host `familylinux browser-host`, which website is in
// front (only while the browser has the focus and the child is not idle) and which websites are open in any tab.
// The agent answers which of them the child's rules block now; their tabs get the "blocked" page. Only host names
// leave the browser, never URLs, titles or page content. The agent knows who the child is from the host's uid.

const HOST = 'org.familylinux.browser';
/** A report at least this often, so that the agent sees time passing and rule changes reach open tabs. */
const HEARTBEAT_MS = 15_000;
/** After this long without input the browser counts as not in use. */
const IDLE_SECONDS = 60;
/** Waits this long after the host went away before starting it again. */
const RECONNECT_MS = 5_000;

let port = null;
let reconnectTimer = null;
let reportTimer = null;
let browserFocused = true;
let idleState = 'active';

function connect() {
  if (port || reconnectTimer) {
    return;
  }
  try {
    port = chrome.runtime.connectNative(HOST);
  } catch (e) {
    console.warn('FamilyLinux: cannot start the host', e);
    scheduleReconnect();
    return;
  }
  port.onMessage.addListener(onAnswer);
  port.onDisconnect.addListener((p) => {
    // Chrome sets runtime.lastError, Firefox the port's error
    const error = p.error?.message ?? chrome.runtime.lastError?.message;
    console.warn('FamilyLinux: the host went away', error);
    port = null;
    scheduleReconnect();
  });
}

function scheduleReconnect() {
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    connect();
    report();
  }, RECONNECT_MS);
}

/** The host name of a web page, or null for anything else (new tab, settings, files). */
function siteOf(url) {
  try {
    const u = new URL(url);
    return u.protocol === 'http:' || u.protocol === 'https:' ? u.hostname : null;
  } catch {
    return null;
  }
}

/** `site` is `name` or one of its subdomains. */
function within(site, name) {
  return site === name || site.endsWith('.' + name);
}

async function report() {
  connect();
  if (!port) {
    return;
  }
  const tabs = await chrome.tabs.query({});
  const open = [...new Set(tabs.map((t) => siteOf(t.url)).filter(Boolean))];
  let active = null;
  if (browserFocused && idleState === 'active') {
    const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    active = tab ? siteOf(tab.url) : null;
  }
  try {
    port.postMessage({ active, open });
  } catch (e) {
    console.warn('FamilyLinux: cannot send', e);
  }
}

/** Reports soon: several events in a row (a tab opened and loaded) make one report. */
function reportSoon() {
  clearTimeout(reportTimer);
  reportTimer = setTimeout(report, 300);
}

async function onAnswer(answer) {
  if (answer.error) {
    console.warn('FamilyLinux:', answer.error);
  }
  const blocked = answer.blocked ?? [];
  if (blocked.length === 0) {
    return;
  }
  const page = chrome.runtime.getURL('blocked.html');
  for (const tab of await chrome.tabs.query({})) {
    const site = siteOf(tab.url);
    if (site && blocked.some((name) => within(site, name))) {
      chrome.tabs.update(tab.id, { url: page + '#' + encodeURIComponent(site) });
    }
  }
}

chrome.tabs.onActivated.addListener(reportSoon);
chrome.tabs.onRemoved.addListener(reportSoon);
chrome.tabs.onUpdated.addListener((_id, change) => {
  if (change.url) {
    reportSoon();
  }
});
chrome.windows.onFocusChanged.addListener((windowId) => {
  browserFocused = windowId !== chrome.windows.WINDOW_ID_NONE;
  reportSoon();
});
chrome.idle.setDetectionInterval(IDLE_SECONDS);
chrome.idle.onStateChanged.addListener((state) => {
  idleState = state;
  reportSoon();
});
// the background may be stopped by the browser; the alarm starts it again
chrome.alarms.create('heartbeat', { periodInMinutes: 1 });
chrome.alarms.onAlarm.addListener(report);
setInterval(report, HEARTBEAT_MS);

chrome.idle.queryState(IDLE_SECONDS).then((state) => {
  idleState = state;
  report();
});
