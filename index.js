// competitive-roadmap.md Task C (Real User Monitoring), added 2026-08-24.
// A thin browser wrapper - consistent with the "thin OTel wrapper"
// philosophy owl24-js/py/java/go already share - around the `web-vitals`
// library for Core Web Vitals, the Navigation Timing API for page-load
// timing, and window error/unhandledrejection listeners for uncaught JS
// errors. Deliberately reuses the EXACT same OTLP ingest endpoints
// (/v1/metrics, /v1/traces, /v1/logs) every server-side SDK already posts
// to - no parallel RUM-specific ingestion path, per that task's own scope.
// Payloads are hand-built to match ingestor.js/worker.js's existing
// flattenMetrics/flattenSpans/flattenLogs expectations exactly (a minimal
// OTLP-JSON shape), rather than pulling in the full
// @opentelemetry/sdk-trace-web + exporter dependency chain, keeping this
// package genuinely lightweight for a browser bundle.
import { onCLS, onFCP, onINP, onLCP, onTTFB } from 'web-vitals';
import { maskSensitiveData, isSensitiveFieldName, configureMasking } from './masking.js';

const SESSION_STORAGE_KEY = '__owl24_rum_session_id';

function randomHex(byteLength) {
  const bytes = new Uint8Array(byteLength);
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < byteLength; i++) bytes[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('');
}

// One session id per browser tab session (sessionStorage, not localStorage -
// a RUM "session" is conventionally a single tab's visit, not a persistent
// cross-visit identity), generated once and reused across every page view
// in that tab so the dashboard can group a visitor's page-load/vitals/error
// events together. Falls back to a fresh per-call id if sessionStorage is
// unavailable (private browsing, an iframe with storage access blocked) -
// degraded (no cross-page-view grouping) rather than fatal.
function getOrCreateSessionId() {
  try {
    let id = sessionStorage.getItem(SESSION_STORAGE_KEY);
    if (!id) {
      id = randomHex(16);
      sessionStorage.setItem(SESSION_STORAGE_KEY, id);
    }
    return id;
  } catch {
    return randomHex(16);
  }
}

// The full URL (path + query string) routinely carries PII - reset-link
// tokens, emails in query params, etc. (Task C's own PII note) - masked
// the same way every other SDK masks span/log attribute values before
// anything leaves the process/browser.
function maskedPageUrl() {
  try {
    return maskSensitiveData(location.href);
  } catch {
    return 'unknown';
  }
}

function attrString(key, value) {
  return { key, value: { stringValue: String(value) } };
}

let ingestConfig = null;

function buildHeaders() {
  return {
    'x-api-key': ingestConfig.apiKey,
    'x-sdk-language': 'web',
    'x-sdk-version': '0.1.0',
    'Content-Type': 'application/json',
  };
}

// keepalive: true is what actually makes this reliable on page unload (a
// vitals/error event firing during navigation away) - without it, the
// browser can cancel an in-flight fetch the instant the page starts
// unloading, silently dropping exactly the events most likely to matter
// (a final CLS score, a crash right before the user leaves).
function post(path, body) {
  if (!ingestConfig) return;
  fetch(`${ingestConfig.ingestBaseUrl}${path}`, {
    method: 'POST',
    headers: buildHeaders(),
    body: JSON.stringify(body),
    keepalive: true,
    mode: 'cors',
  }).catch((err) => {
    console.error('[Owl24Web] send failed:', err.message);
  });
}

function resourceAttributes() {
  return [attrString('service.name', ingestConfig.serviceName)];
}

// --- Core Web Vitals -> /v1/metrics --------------------------------------
// One gauge data point per vitals callback, matching utils.js's
// flattenMetrics (metric.gauge.dataPoints[].asDouble, labels via
// dp.attributes). metric_name convention: "web_vitals.<name>" (lcp/cls/inp/
// fcp/ttfb), lowercased to match this SDK's own naming, not web-vitals'
// own PascalCase-ish metric.name.
function sendVital(metric) {
  const timeUnixNano = Date.now() * 1e6;
  post('/v1/metrics', {
    resourceMetrics: [{
      resource: { attributes: resourceAttributes() },
      scopeMetrics: [{
        metrics: [{
          name: `web_vitals.${metric.name.toLowerCase()}`,
          gauge: {
            dataPoints: [{
              timeUnixNano,
              asDouble: metric.value,
              attributes: [
                attrString('page_url', maskedPageUrl()),
                attrString('session_id', getOrCreateSessionId()),
                attrString('rating', metric.rating || 'unknown'),
                attrString('rum', 'true'),
              ],
            }],
          },
        }],
      }],
    }],
  });
}

// --- Page-load timing -> /v1/traces ---------------------------------------
// One span per page load, matching utils.js's flattenSpans. Not correlated
// with any server-side trace in v1 (a real client/server trace-context
// handoff is real scope beyond "capture page-load timing" - see Task C's
// own explicit v1 boundaries) - trace_id/span_id are fresh random hex, this
// span's only relationship to anything else is page_url/session_id.
function sendPageLoad() {
  const nav = performance.getEntriesByType('navigation')[0];
  if (!nav) return; // Navigation Timing API unsupported/unavailable - skip rather than send garbage

  const startTimeUnixNano = (performance.timeOrigin + nav.startTime) * 1e6;
  const endTimeUnixNano = (performance.timeOrigin + nav.loadEventEnd) * 1e6;
  if (!(endTimeUnixNano > startTimeUnixNano)) return; // loadEventEnd not yet populated - skip, a later call site would double-send anyway

  post('/v1/traces', {
    resourceSpans: [{
      resource: { attributes: resourceAttributes() },
      scopeSpans: [{
        spans: [{
          traceId: randomHex(16),
          spanId: randomHex(8),
          parentSpanId: null,
          name: 'page_load',
          startTimeUnixNano,
          endTimeUnixNano,
          status: { code: 0 },
          attributes: [
            attrString('page_url', maskedPageUrl()),
            attrString('session_id', getOrCreateSessionId()),
            attrString('rum', 'true'),
          ],
        }],
      }],
    }],
  });
}

// --- Uncaught JS errors -> /v1/logs ---------------------------------------
// Matches utils.js's flattenLogs (record.body.stringValue, record.attributes,
// record.severityText). Error messages/stacks are masked the same as every
// other SDK's crash-capture log line - a stack trace can leak PII embedded
// in a thrown Error's own message.
function sendError(origin, message, stack) {
  post('/v1/logs', {
    resourceLogs: [{
      resource: { attributes: resourceAttributes() },
      scopeLogs: [{
        logRecords: [{
          timeUnixNano: Date.now() * 1e6,
          severityText: 'ERROR',
          severityNumber: 17,
          body: { stringValue: maskSensitiveData(`[${origin}] ${message}\n${stack || ''}`) },
          attributes: [
            attrString('page_url', maskedPageUrl()),
            attrString('session_id', getOrCreateSessionId()),
            attrString('rum', 'true'),
          ],
        }],
      }],
    }],
  });
}

let errorCaptureRegistered = false;
function setupErrorCapture() {
  if (errorCaptureRegistered) return;
  errorCaptureRegistered = true;

  window.addEventListener('error', (event) => {
    // event.error is undefined for a resource-load error (a failed <img>/
    // <script>) rather than a real JS exception - message/filename/lineno
    // are still meaningful there, so this doesn't require event.error.
    const err = event.error;
    sendError('uncaught_exception', err?.message || event.message || 'Unknown error', err?.stack);
  });

  window.addEventListener('unhandledrejection', (event) => {
    const reason = event.reason;
    const message = reason instanceof Error ? reason.message : String(reason);
    sendError('unhandled_rejection', message, reason instanceof Error ? reason.stack : undefined);
  });
}

export const Owl24Web = {
  /**
   * @param {string} apiKey
   * @param {{ serviceName?: string, ingestBaseUrl?: string, disableErrorCapture?: boolean, maskFields?: string[], internalHostnameSuffixes?: string[] }} [options]
   */
  init(apiKey, options = {}) {
    if (!apiKey) {
      console.error('[Owl24Web] API key required.');
      return;
    }
    if (typeof window === 'undefined') {
      console.error('[Owl24Web] init() must run in a browser environment.');
      return;
    }

    configureMasking(options);
    ingestConfig = {
      apiKey,
      serviceName: options.serviceName || 'browser',
      // Same fully-hosted, fixed ingest endpoint every other SDK hardcodes -
      // see owl24-js/index.js's identical comment for why this isn't
      // customer-configurable.
      ingestBaseUrl: options.ingestBaseUrl || 'https://ingest.owl24.dev',
    };

    onLCP(sendVital);
    onCLS(sendVital);
    onINP(sendVital);
    onFCP(sendVital);
    onTTFB(sendVital);

    // 'load' has usually already fired by the time a script tag executes
    // and calls init() - checking readyState covers that instead of
    // registering a listener for an event that already happened. The
    // setTimeout(..., 0) deferral is required, not cosmetic: the Navigation
    // Timing spec only populates nav.loadEventEnd (what sendPageLoad reads)
    // AFTER every 'load' listener has finished running, so calling
    // sendPageLoad() synchronously from inside a 'load' listener always
    // reads loadEventEnd as 0 - sendPageLoad's own start<end guard then
    // silently drops the span every single time. Confirmed live via a real
    // Chromium/Playwright run: zero /v1/traces requests ever sent before
    // this fix, with metrics/logs both firing correctly - isolating the bug
    // to exactly this ordering issue. Deferring by one macrotask (even 0ms)
    // runs after the browser has finished stamping loadEventEnd.
    if (document.readyState === 'complete') {
      setTimeout(sendPageLoad, 0);
    } else {
      window.addEventListener('load', () => setTimeout(sendPageLoad, 0));
    }

    if (!options.disableErrorCapture) {
      setupErrorCapture();
    }
  },
};

export default Owl24Web;
