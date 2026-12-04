/* glpi-siem-bridge v0.2.0 — External Strict-CSP UI Script */
'use strict';

(function () {
    function initResetFilters() {
        var resetBtn = document.querySelector('[data-siembridge-reset-filters]');
        if (!resetBtn) {
            return;
        }
        resetBtn.addEventListener('click', function () {
            var targetUrl = resetBtn.getAttribute('data-reset-url');
            if (targetUrl) {
                window.location.assign(targetUrl);
            }
        });
    }

    function initQuickSearch() {
        var searchInput = document.querySelector('[data-siembridge-quick-search]');
        var tableBody = document.querySelector('[data-siembridge-audit-tbody]');
        var counterEl = document.querySelector('[data-siembridge-visible-count]');
        if (!searchInput || !tableBody) {
            return;
        }

        searchInput.addEventListener('input', function () {
            var needle = searchInput.value.trim().toLowerCase();
            var rows = tableBody.querySelectorAll('tr[data-siembridge-row]');
            var visible = 0;

            for (var i = 0; i < rows.length; i++) {
                var row = rows[i];
                var haystack = (row.getAttribute('data-search-text') || row.textContent || '').toLowerCase();
                if (needle === '' || haystack.indexOf(needle) !== -1) {
                    row.classList.remove('siembridge-row-hidden');
                    visible++;
                } else {
                    row.classList.add('siembridge-row-hidden');
                }
            }

            if (counterEl) {
                counterEl.textContent = String(visible);
            }
        });
    }

    function initCopyHashButtons() {
        var buttons = document.querySelectorAll('[data-siembridge-copy-hash]');
        for (var i = 0; i < buttons.length; i++) {
            buttons[i].addEventListener('click', function (event) {
                var btn = event.currentTarget;
                var hashValue = btn.getAttribute('data-siembridge-copy-hash') || '';
                if (!hashValue || !navigator.clipboard) {
                    return;
                }
                navigator.clipboard.writeText(hashValue).then(function () {
                    var original = btn.getAttribute('data-original-label') || 'Copy';
                    btn.setAttribute('data-original-label', original);
                    btn.textContent = 'Copied';
                    window.setTimeout(function () {
                        btn.textContent = original;
                    }, 1500);
                }).catch(function () {
                    // Fail-open if clipboard access is denied
                });
            });
        }
    }

    function initSinkConfigToggle() {
        var sinkSelect = document.querySelector('[data-siembridge-sink-select]');
        if (!sinkSelect) {
            return;
        }

        function updateSinkSections() {
            var selected = sinkSelect.value;
            var sections = document.querySelectorAll('[data-sink-group]');
            for (var i = 0; i < sections.length; i++) {
                var group = sections[i].getAttribute('data-sink-group');
                if (group === selected) {
                    sections[i].classList.remove('siembridge-sink-section--hidden');
                } else {
                    sections[i].classList.add('siembridge-sink-section--hidden');
                }
            }
        }

        sinkSelect.addEventListener('change', updateSinkSections);
        updateSinkSections();
    }

    function initProgressBars() {
        var bars = document.querySelectorAll('[data-siembridge-progress]');
        for (var i = 0; i < bars.length; i++) {
            var pct = parseFloat(bars[i].getAttribute('data-siembridge-progress') || '0');
            if (!Number.isFinite(pct) || pct < 0) {
                pct = 0;
            }
            if (pct > 100) {
                pct = 100;
            }
            bars[i].style.width = pct + '%';
        }
    }

    document.addEventListener('DOMContentLoaded', function () {
        initResetFilters();
        initQuickSearch();
        initCopyHashButtons();
        initSinkConfigToggle();
        initProgressBars();
    });
})();
