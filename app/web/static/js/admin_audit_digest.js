(function () {
  "use strict";

  function getThreshold(id, fallback) {
    var el = document.getElementById(id);
    if (!el) {
      return fallback;
    }
    var value = parseInt(el.value || "", 10);
    if (!Number.isFinite(value) || value < 1) {
      return fallback;
    }
    return value;
  }

  function fmtDate(value) {
    if (!value) {
      return "";
    }
    try {
      return new Date(value).toLocaleString();
    } catch (_err) {
      return String(value);
    }
  }

  function esc(value) {
    return String(value === null || value === undefined ? "" : value)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function renderTable(id, rows, columns) {
    var body = document.getElementById(id);
    if (!body) {
      return;
    }
    if (!rows || rows.length === 0) {
      body.innerHTML = '<tr><td colspan="' + columns.length + '">'+gkrAdminHTML("No data")+'</td></tr>';
      return;
    }
    body.innerHTML = rows
      .map(function (row) {
        var cells = columns
          .map(function (col) {
            var value = row[col.key];
            if (col.format === "date") {
              value = fmtDate(value);
            }
            return "<td>" + esc(value) + "</td>";
          })
          .join("");
        return "<tr>" + cells + "</tr>";
      })
      .join("");
  }

  function renderTimeline(payload) {
    var root = document.getElementById("audit-digest-timeline");
    if (!root) {
      return;
    }
    var buckets = ((payload || {}).timeline || {}).buckets || [];
    if (!buckets.length) {
      root.innerHTML = '<div class="audit-digest-empty">'+gkrAdminHTML("No timeline data")+'</div>';
      return;
    }
    var totals = buckets.map(function (bucket) {
      var sum = 0;
      var counts = bucket.counts || {};
      Object.keys(counts).forEach(function (eventType) {
        sum += Number(counts[eventType] || 0);
      });
      return sum;
    });
    var maxTotal = Math.max.apply(null, totals.concat([1]));
    root.innerHTML = buckets
      .map(function (bucket, idx) {
        var total = totals[idx];
        var width = Math.max(1, Math.round((total / maxTotal) * 24));
        var bar = "■".repeat(width);
        return (
          '<div class="audit-bar-wrap">' +
          '<div class="audit-bar-label">' +
          esc(bucket.bucket_start.slice(11, 16) + " ") +
          "</div>" +
          '<div class="audit-bar-track" title="' +
          esc(bucket.bucket_start + " " + gkrAdminText("Total") + "=" + total) +
          '">' +
          esc(bar) +
          "</div>" +
          '<div class="audit-bar-total">' +
          esc(total) +
          "</div>" +
          "</div>"
        );
      })
      .join("");
  }

  function renderAnomalies(payload) {
    var root = document.getElementById("audit-digest-anomalies");
    if (!root) {
      return;
    }
    var anomalies = (payload || {}).anomalies || {};
    var ruleA = anomalies.rule_a || [];
    var ruleB = anomalies.rule_b || [];
    var ruleC = anomalies.rule_c || {};
    var ruleCState = ruleC.triggered ? gkrAdminText("Triggered") : gkrAdminText("Normal");
    var html = "";
    html += '<div class="audit-anomaly-card"><h3>'+gkrAdminHTML("Rule A")+'</h3>';
    if (!ruleA.length) {
      html += "<p>"+gkrAdminHTML("Normal")+"</p>";
    } else {
      html +=
        "<ul>" +
        ruleA
          .map(function (row) {
            return "<li>" + esc(row.ip_key + " " + row.event_type + " " + row.total_5m) + "</li>";
          })
          .join("") +
        "</ul>";
    }
    html += "</div>";
    html += '<div class="audit-anomaly-card"><h3>'+gkrAdminHTML("Rule B")+'</h3>';
    if (!ruleB.length) {
      html += "<p>"+gkrAdminHTML("Normal")+"</p>";
    } else {
      html +=
        "<ul>" +
        ruleB
          .map(function (row) {
            return "<li>" + esc(String(row.user_id_key) + " " + row.total_10m) + "</li>";
          })
          .join("") +
        "</ul>";
    }
    html += "</div>";
    html += '<div class="audit-anomaly-card"><h3>'+gkrAdminHTML("Rule C")+'</h3>';
    html += "<p>" + esc(ruleCState) + "</p>";
    html +=
      "<p>" +
      esc(
        "rate_limit_triggered_10m=" +
          String(ruleC.rate_limit_triggered_10m || 0) +
          ", ip_block_triggered_10m=" +
          String(ruleC.ip_block_triggered_10m || 0) +
          ", " + gkrAdminText("Threshold") + "=" +
          String(ruleC.threshold || 0)
      ) +
      "</p>";
    html += "</div>";
    root.innerHTML = html;
  }

  async function loadDigest() {
    var a = getThreshold("rule-a-threshold", 30);
    var b = getThreshold("rule-b-threshold", 10);
    var c = getThreshold("rule-c-threshold", 50);
    var query =
      "/api/admin/audit/digest?rule_a_threshold=" +
      encodeURIComponent(String(a)) +
      "&rule_b_threshold=" +
      encodeURIComponent(String(b)) +
      "&rule_c_threshold=" +
      encodeURIComponent(String(c));
    var response = await authFetch(query, { method: "GET" });
    if (!response.ok) {
      return;
    }
    var payload = await response.json();
    renderTimeline(payload);
    renderAnomalies(payload);
    renderTable("audit-digest-top-ips", payload.top_ips || [], [
      { key: "ip" },
      { key: "event_type" },
      { key: "total" },
      { key: "last_seen_at", format: "date" },
    ]);
    renderTable("audit-digest-top-users", payload.top_users || [], [
      { key: "user_id" },
      { key: "event_type" },
      { key: "total" },
      { key: "last_seen_at", format: "date" },
    ]);
    renderTable("audit-digest-top-paths", payload.top_paths || [], [
      { key: "path" },
      { key: "event_type" },
      { key: "total" },
      { key: "last_seen_at", format: "date" },
    ]);
  }

  function bind() {
    var refresh = document.getElementById("audit-digest-refresh");
    if (refresh) {
      refresh.addEventListener("click", function () {
        loadDigest();
      });
    }
  }

  function init() {
    bind();
    loadDigest();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
    return;
  }
  init();
})();
