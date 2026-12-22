/* MiniTrap Dashboard Client Logic
 * Uses safe DOM creation (textContent) exclusively — never innerHTML —
 * so attacker-controlled metadata cannot cause XSS in the dashboard.
 */

(function () {
    "use strict";

    const charts = {};

    function formatTs(isoString) {
        if (!isoString) {
            return "—";
        }
        return String(isoString).slice(0, 19).replace("T", " ");
    }

    function updateLastUpdated() {
        const el = document.getElementById("last-updated");
        if (!el) {
            return;
        }
        const now = new Date();
        el.textContent = "Updated " + now.toTimeString().slice(0, 8);
    }

    function createCell(text, className) {
        const td = document.createElement("td");
        if (className) {
            td.className = className;
        }
        td.textContent = text == null || text === "" ? "—" : String(text);
        return td;
    }

    function createIpCell(ip) {
        const td = document.createElement("td");
        td.className = "mono";
        const link = document.createElement("a");
        link.className = "ip-link";
        link.href = "/ip/" + encodeURIComponent(String(ip || ""));
        link.textContent = String(ip || "—");
        td.appendChild(link);
        return td;
    }

    function createSeverityCell(severity) {
        const td = document.createElement("td");
        const badge = document.createElement("span");
        const sev = String(severity || "INFO").toUpperCase();
        badge.className = "sev sev-" + sev.toLowerCase();
        badge.textContent = sev;
        td.appendChild(badge);
        return td;
    }

    function setText(id, value) {
        const el = document.getElementById(id);
        if (el) {
            el.textContent = String(value);
        }
    }

    function renderServiceCards(services) {
        const grid = document.getElementById("service-status-grid");
        if (!grid) {
            return;
        }
        grid.textContent = "";
        services.forEach(function (svc) {
            const card = document.createElement("article");
            card.className = "service-card";

            const top = document.createElement("div");
            top.className = "service-top";

            const name = document.createElement("span");
            name.className = "service-name mono";
            name.textContent = svc.service_name;

            const badge = document.createElement("span");
            const isRunning = svc.status === "RUNNING";
            badge.className = "badge " + (isRunning ? "badge-running" : "badge-stopped");
            badge.textContent = svc.status;

            top.appendChild(name);
            top.appendChild(badge);

            const port = document.createElement("p");
            port.className = "muted";
            port.textContent = "Port: " + svc.configured_port;

            const started = document.createElement("p");
            started.className = "muted small";
            started.textContent = "Last started: " + formatTs(svc.last_started);

            card.appendChild(top);
            card.appendChild(port);
            card.appendChild(started);
            grid.appendChild(card);
        });
    }

    function renderRecentAlerts(alerts) {
        const body = document.getElementById("recent-alerts-body");
        if (!body) {
            return;
        }
        body.textContent = "";
        if (!alerts || alerts.length === 0) {
            const tr = document.createElement("tr");
            const td = document.createElement("td");
            td.colSpan = 5;
            td.className = "empty-row";
            td.textContent = "No suspected alerts recorded yet.";
            tr.appendChild(td);
            body.appendChild(tr);
            return;
        }
        alerts.forEach(function (alert) {
            const tr = document.createElement("tr");
            tr.appendChild(createCell(formatTs(alert.timestamp), "mono nowrap"));
            tr.appendChild(createIpCell(alert.source_ip));
            tr.appendChild(createCell(alert.alert_type, "mono"));
            tr.appendChild(createSeverityCell(alert.severity));
            tr.appendChild(createCell(alert.description));
            body.appendChild(tr);
        });
    }

    function upsertChart(canvasId, config) {
        const canvas = document.getElementById(canvasId);
        if (!canvas || typeof window.Chart === "undefined") {
            return;
        }
        if (charts[canvasId]) {
            charts[canvasId].data.labels = config.data.labels;
            charts[canvasId].data.datasets = config.data.datasets;
            charts[canvasId].update();
            return;
        }
        charts[canvasId] = new window.Chart(canvas.getContext("2d"), config);
    }

    function chartBaseOptions() {
        return {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    labels: { color: "#b6c2d1", boxWidth: 12 },
                },
            },
            scales: {
                x: {
                    ticks: { color: "#8b98a8" },
                    grid: { color: "rgba(139, 152, 168, 0.08)" },
                },
                y: {
                    beginAtZero: true,
                    ticks: { color: "#8b98a8", precision: 0 },
                    grid: { color: "rgba(139, 152, 168, 0.08)" },
                },
            },
        };
    }

    function renderCharts(stats) {
        const timeData = stats.connections_over_time || [];
        upsertChart("chart-connections-time", {
            type: "line",
            data: {
                labels: timeData.map(function (p) { return p.label; }),
                datasets: [{
                    label: "Connections",
                    data: timeData.map(function (p) { return p.count; }),
                    borderColor: "#3b82f6",
                    backgroundColor: "rgba(59, 130, 246, 0.16)",
                    fill: true,
                    tension: 0.25,
                    pointRadius: 2,
                }],
            },
            options: chartBaseOptions(),
        });

        const serviceData = stats.traffic_by_service || [];
        upsertChart("chart-service-traffic", {
            type: "doughnut",
            data: {
                labels: serviceData.length ? serviceData.map(function (p) { return p.label; }) : ["No data"],
                datasets: [{
                    data: serviceData.length ? serviceData.map(function (p) { return p.count; }) : [0],
                    backgroundColor: ["#3b82f6", "#22c55e", "#f59e0b"],
                    borderColor: "#111720",
                    borderWidth: 2,
                }],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { labels: { color: "#b6c2d1" } } },
            },
        });

        const sevData = stats.severity_distribution || [];
        const sevColors = {
            INFO: "#3b82f6",
            LOW: "#94a3b8",
            MEDIUM: "#f59e0b",
            HIGH: "#ef4444",
            CRITICAL: "#b91c1c",
        };
        upsertChart("chart-severity", {
            type: "doughnut",
            data: {
                labels: sevData.length ? sevData.map(function (p) { return p.label; }) : ["No data"],
                datasets: [{
                    data: sevData.length ? sevData.map(function (p) { return p.count; }) : [0],
                    backgroundColor: sevData.length
                        ? sevData.map(function (p) { return sevColors[p.label] || "#64748b"; })
                        : ["#222d3c"],
                    borderColor: "#111720",
                    borderWidth: 2,
                }],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { labels: { color: "#b6c2d1" } } },
            },
        });

        const ipData = stats.top_source_ips || [];
        upsertChart("chart-top-ips", {
            type: "bar",
            data: {
                labels: ipData.map(function (p) { return p.label; }),
                datasets: [{
                    label: "Events",
                    data: ipData.map(function (p) { return p.count; }),
                    backgroundColor: "#6366f1",
                    borderRadius: 4,
                }],
            },
            options: chartBaseOptions(),
        });

        const typeData = stats.event_type_counts || [];
        upsertChart("chart-event-types", {
            type: "bar",
            data: {
                labels: typeData.map(function (p) { return p.label; }),
                datasets: [{
                    label: "Count",
                    data: typeData.map(function (p) { return p.count; }),
                    backgroundColor: "#14b8a6",
                    borderRadius: 4,
                }],
            },
            options: chartBaseOptions(),
        });
    }

    async function refreshOverview() {
        try {
            const [ovRes, statsRes] = await Promise.all([
                fetch("/api/overview"),
                fetch("/api/stats?hours=24"),
            ]);
            if (ovRes.ok) {
                const ov = await ovRes.json();
                setText("kpi-total-connections", ov.overview.total_connections);
                setText("kpi-unique-ips", ov.overview.unique_source_ips);
                setText("kpi-login-attempts", ov.overview.total_login_attempts);
                setText("kpi-suspicious-events", ov.overview.suspicious_events);
                setText("kpi-http-connections", ov.overview.http_connections);
                setText("kpi-tcp-connections", ov.overview.tcp_connections);
                renderServiceCards(ov.services || []);
                renderRecentAlerts(ov.recent_alerts || []);
            }
            if (statsRes.ok) {
                renderCharts(await statsRes.json());
            }
            updateLastUpdated();
        } catch (_err) {
            // Keep last rendered state visible on transient network failure.
        }
    }

    function initOverviewPage() {
        refreshOverview();
        const btn = document.getElementById("refresh-overview-btn");
        if (btn) {
            btn.addEventListener("click", refreshOverview);
        }
        window.setInterval(refreshOverview, 10000);
    }

    function initEventsPage() {
        const form = document.getElementById("events-filter-form");
        const body = document.getElementById("events-table-body");
        const pagination = document.querySelector(".pagination");
        const prevBtn = document.getElementById("prev-page-btn");
        const nextBtn = document.getElementById("next-page-btn");
        const pageLabel = document.getElementById("pagination-label");
        const refreshBtn = document.getElementById("refresh-events-btn");
        const resetBtn = document.getElementById("reset-filters-btn");
        const autoToggle = document.getElementById("auto-refresh-toggle");
        const eventTypeSelect = document.getElementById("filter-event-type");

        let currentPage = pagination ? parseInt(pagination.dataset.page || "1", 10) : 1;
        let totalPages = pagination ? parseInt(pagination.dataset.totalPages || "1", 10) : 1;
        const perPage = pagination ? parseInt(pagination.dataset.perPage || "20", 10) : 20;

        function buildQuery(pageNum) {
            const params = new URLSearchParams();
            params.set("page", String(pageNum));
            params.set("per_page", String(perPage));
            const ip = (document.getElementById("filter-ip")?.value || "").trim();
            const service = document.getElementById("filter-service")?.value || "";
            const severity = document.getElementById("filter-severity")?.value || "";
            const eventType = eventTypeSelect ? eventTypeSelect.value : "";
            if (ip) params.set("ip", ip);
            if (service) params.set("service", service);
            if (severity) params.set("severity", severity);
            if (eventType) params.set("event_type", eventType);
            return params.toString();
        }

        function syncEventTypeOptions(types) {
            if (!eventTypeSelect || !Array.isArray(types)) {
                return;
            }
            const currentValue = eventTypeSelect.value;
            const existing = new Set(Array.from(eventTypeSelect.options).map(function (o) { return o.value; }));
            types.forEach(function (t) {
                if (!existing.has(t)) {
                    const opt = document.createElement("option");
                    opt.value = t;
                    opt.textContent = t;
                    eventTypeSelect.appendChild(opt);
                }
            });
            eventTypeSelect.value = currentValue;
        }

        async function loadEvents(pageNum) {
            try {
                const res = await fetch("/api/events?" + buildQuery(pageNum));
                if (!res.ok) {
                    return;
                }
                const payload = await res.json();
                currentPage = payload.page;
                totalPages = payload.total_pages;

                setText("events-total-count", payload.total);
                syncEventTypeOptions(payload.event_types);

                body.textContent = "";
                if (!payload.events.length) {
                    const tr = document.createElement("tr");
                    const td = document.createElement("td");
                    td.colSpan = 6;
                    td.className = "empty-row";
                    td.textContent = "No events match the current filters.";
                    tr.appendChild(td);
                    body.appendChild(tr);
                } else {
                    payload.events.forEach(function (ev) {
                        const tr = document.createElement("tr");
                        tr.appendChild(createCell(formatTs(ev.timestamp), "mono nowrap"));
                        tr.appendChild(createIpCell(ev.source_ip));
                        tr.appendChild(createCell(ev.service, "mono"));
                        tr.appendChild(createCell(ev.event_type, "mono"));
                        tr.appendChild(createSeverityCell(ev.severity));
                        tr.appendChild(createCell(ev.description));
                        body.appendChild(tr);
                    });
                }

                if (pageLabel) {
                    pageLabel.textContent = "Page " + currentPage + " of " + totalPages;
                }
                if (prevBtn) prevBtn.disabled = currentPage <= 1;
                if (nextBtn) nextBtn.disabled = currentPage >= totalPages;
                updateLastUpdated();
            } catch (_err) {
                // Ignore transient errors while auto-refreshing.
            }
        }

        if (form) {
            form.addEventListener("submit", function (e) {
                e.preventDefault();
                loadEvents(1);
            });
        }
        if (resetBtn) {
            resetBtn.addEventListener("click", function () {
                document.getElementById("filter-ip").value = "";
                document.getElementById("filter-service").value = "";
                document.getElementById("filter-severity").value = "";
                if (eventTypeSelect) eventTypeSelect.value = "";
                loadEvents(1);
            });
        }
        if (prevBtn) {
            prevBtn.addEventListener("click", function () {
                if (currentPage > 1) loadEvents(currentPage - 1);
            });
        }
        if (nextBtn) {
            nextBtn.addEventListener("click", function () {
                if (currentPage < totalPages) loadEvents(currentPage + 1);
            });
        }
        if (refreshBtn) {
            refreshBtn.addEventListener("click", function () {
                loadEvents(currentPage);
            });
        }
        window.setInterval(function () {
            if (!autoToggle || autoToggle.checked) {
                loadEvents(currentPage);
            }
        }, 5000);
    }

    const page = document.body.dataset.page;
    if (page === "overview") {
        initOverviewPage();
    } else if (page === "events") {
        initEventsPage();
    }
})();
