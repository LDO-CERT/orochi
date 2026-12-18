// Playbooks page: create/edit modal, plugin checklist and card filters.
// Plugin names/comments come from the DB (json_script) and are only ever set as text or attributes.
(function () {
const gettext = typeof window.gettext === 'function' ? window.gettext : function (s) { return s; };
const interpolate = typeof window.interpolate === 'function'
  ? window.interpolate
  : function (fmt, obj, named) {
      if (named) return fmt.replace(/%\(\w+\)s/g, function (m) { return String(obj[m.slice(2, -2)]); });
      let i = 0;
      return fmt.replace(/%s/g, function () { return String(obj[i++]); });
    };

const PLUGINS_BY_OS = (function () {
  const el = document.getElementById('playbook-plugins-by-os');
  try { return el ? JSON.parse(el.textContent) : {}; } catch (e) { return {}; }
})();

function getModal() {
  return document.getElementById('modal-update');
}

function openModal() {
  if (typeof window.openOrochiModal === 'function') {
    window.openOrochiModal('max-w-3xl');
    return;
  }
  const modal = getModal();
  if (modal) {
    modal.classList.remove('hidden');
    modal.classList.add('flex');
    modal.setAttribute('aria-hidden', 'false');
    modal.setAttribute('aria-modal', 'true');
  }
}

function closeModal() {
  if (typeof window.closeOrochiModal === 'function') {
    window.closeOrochiModal();
    return;
  }
  const modal = getModal();
  if (modal) {
    modal.classList.add('hidden');
    modal.classList.remove('flex');
    modal.setAttribute('aria-hidden', 'true');
    modal.removeAttribute('aria-modal');
  }
}

// Update selected plugins counter
function updatePluginCount() {
  const checked = document.querySelectorAll('#plugin-checklist-container input[type="checkbox"]:checked').length;
  const countSpan = document.getElementById('selected-plugins-count');
  if (countSpan) countSpan.textContent = checked;
}

// Populate plugins checklist for selected OS
function renderPluginChecklist(os, selectedPlugins = []) {
  const container = document.getElementById('plugin-checklist-container');
  const noPluginsMsg = document.getElementById('no-plugins-msg');
  if (!container) return;

  container.replaceChildren();
  const plugins = PLUGINS_BY_OS[os] || [];

  if (plugins.length === 0) {
    if (noPluginsMsg) noPluginsMsg.classList.remove('hidden');
    updatePluginCount();
    return;
  }
  if (noPluginsMsg) noPluginsMsg.classList.add('hidden');

  const selectedSet = new Set(selectedPlugins.map(p => p.trim().toLowerCase()));

  plugins.forEach(p => {
    const shortName = p.name.split('.').pop();
    const isChecked = selectedSet.has(p.name.toLowerCase()) || selectedSet.has(shortName.toLowerCase());

    const item = document.createElement('label');
    item.className = 'plugin-item flex items-start gap-2 p-2 rounded-lg hover:bg-zinc-100 dark:hover:bg-zinc-700/50 cursor-pointer transition-colors border border-transparent hover:border-zinc-200 dark:hover:border-zinc-600';
    item.dataset.name = p.name.toLowerCase();

    const input = document.createElement('input');
    input.type = 'checkbox';
    input.name = 'plugins';
    input.value = p.name;
    input.checked = isChecked;
    input.className = 'mt-0.5 rounded border-zinc-300 dark:border-zinc-600 text-indigo-600 focus:ring-indigo-500 dark:bg-zinc-700 cursor-pointer';
    input.addEventListener('change', updatePluginCount);

    const body = document.createElement('div');
    body.className = 'flex-1 min-w-0';
    const nameEl = document.createElement('div');
    nameEl.className = 'text-[11px] font-mono font-semibold text-zinc-800 dark:text-zinc-200 truncate';
    nameEl.title = p.name;
    nameEl.textContent = p.name;
    body.appendChild(nameEl);
    if (p.comment) {
      const commentEl = document.createElement('div');
      commentEl.className = 'text-[10px] text-zinc-500 dark:text-zinc-400 truncate mt-0.5';
      commentEl.title = p.comment;
      commentEl.textContent = p.comment;
      body.appendChild(commentEl);
    }
    item.append(input, body);
    container.appendChild(item);
  });

  updatePluginCount();
}

document.addEventListener('DOMContentLoaded', function() {
  const osSelect = document.getElementById('playbook-os-select');
  const pluginSearch = document.getElementById('plugin-search-input');
  const btnSelectAll = document.getElementById('btn-select-all-plugins');
  const btnDeselectAll = document.getElementById('btn-deselect-all-plugins');
  const playbookSearch = document.getElementById('playbook-search');
  const filterPills = document.querySelectorAll('#filter-pills .filter-btn');
  const btnCreate = document.getElementById('btn-create-playbook');

  // OS Select Change
  if (osSelect) {
    osSelect.addEventListener('change', function() {
      renderPluginChecklist(this.value);
    });
  }

  // Modal Close Button
  const btnClose = document.getElementById('btn-modal-close');
  if (btnClose) {
    btnClose.addEventListener('click', closeModal);
  }

  // New Playbook Button
  if (btnCreate) {
    btnCreate.addEventListener('click', function() {
      document.getElementById('form-action').value = 'create';
      document.getElementById('form-playbook-id').value = '';
      document.getElementById('modal-title').textContent = gettext('Create New Custom Playbook');
      document.getElementById('modal-submit-label').textContent = gettext('Create Playbook');
      document.getElementById('modal-submit-icon').className = 'fa-solid fa-plus text-xs';

      document.getElementById('playbook-name-input').value = '';
      document.getElementById('playbook-desc-input').value = '';
      document.getElementById('playbook-tags-input').value = '';
      document.getElementById('playbook-visibility-select').value = 'private';
      document.getElementById('playbook-icon-select').value = 'fa-bolt';
      document.getElementById('playbook-color-select').value = 'indigo';
      document.getElementById('playbook-os-select').value = 'Windows';
      document.getElementById('playbook-os-select').disabled = false;

      renderPluginChecklist('Windows', []);
      openModal();
    });
  }

  // Edit Playbook Buttons
  document.querySelectorAll('.btn-edit-playbook').forEach(btn => {
    btn.addEventListener('click', function() {
      const id = this.dataset.id;
      const name = this.dataset.name;
      const os = this.dataset.os;
      const desc = this.dataset.description;
      const icon = this.dataset.icon || 'fa-bolt';
      const color = this.dataset.color || 'indigo';
      const tags = this.dataset.tags;
      const plugins = (this.dataset.plugins || '').split(',').filter(Boolean);

      document.getElementById('form-action').value = 'edit';
      document.getElementById('form-playbook-id').value = id;
      document.getElementById('modal-title').textContent = gettext('Edit Custom Playbook');
      document.getElementById('modal-submit-label').textContent = gettext('Save Changes');
      document.getElementById('modal-submit-icon').className = 'fa-solid fa-floppy-disk text-xs';

      document.getElementById('playbook-name-input').value = name;
      document.getElementById('playbook-desc-input').value = desc;
      document.getElementById('playbook-tags-input').value = tags;
      document.getElementById('playbook-visibility-select').value = this.dataset.visibility || 'private';
      document.getElementById('playbook-icon-select').value = icon;
      document.getElementById('playbook-color-select').value = color;
      document.getElementById('playbook-os-select').value = os;

      renderPluginChecklist(os, plugins);
      openModal();
    });
  });

  // Select / Deselect all visible plugins
  if (btnSelectAll) {
    btnSelectAll.addEventListener('click', function() {
      document.querySelectorAll('#plugin-checklist-container .plugin-item:not(.hidden) input[type="checkbox"]').forEach(cb => {
        cb.checked = true;
      });
      updatePluginCount();
    });
  }
  if (btnDeselectAll) {
    btnDeselectAll.addEventListener('click', function() {
      document.querySelectorAll('#plugin-checklist-container input[type="checkbox"]').forEach(cb => {
        cb.checked = false;
      });
      updatePluginCount();
    });
  }

  // Plugin list search in modal
  if (pluginSearch) {
    pluginSearch.addEventListener('input', function() {
      const query = this.value.toLowerCase().trim();
      document.querySelectorAll('#plugin-checklist-container .plugin-item').forEach(item => {
        const name = item.dataset.name || '';
        if (!query || name.includes(query)) {
          item.classList.remove('hidden');
        } else {
          item.classList.add('hidden');
        }
      });
    });
  }

  // Playbook filtering & search on main page
  let activeFilter = 'all';
  let searchQuery = '';

  function applyCardFilters() {
    let visibleCount = 0;
    const cards = document.querySelectorAll('.playbook-card');
    const noResults = document.getElementById('no-filter-results');

    cards.forEach(card => {
      const cardOs = card.dataset.os || '';
      const cardType = card.dataset.type || '';
      const cardSearch = card.dataset.search || '';

      let matchesFilter = true;
      if (activeFilter === 'windows') matchesFilter = (cardOs === 'windows');
      else if (activeFilter === 'linux') matchesFilter = (cardOs === 'linux');
      else if (activeFilter === 'mac') matchesFilter = (cardOs === 'mac');
      else if (activeFilter === 'custom') matchesFilter = (cardType === 'custom');
      else if (activeFilter === 'builtin') matchesFilter = (cardType === 'builtin');

      let matchesSearch = true;
      if (searchQuery) {
        matchesSearch = cardSearch.includes(searchQuery);
      }

      if (matchesFilter && matchesSearch) {
        card.classList.remove('hidden');
        visibleCount++;
      } else {
        card.classList.add('hidden');
      }
    });

    if (noResults) {
      if (visibleCount === 0 && cards.length > 0) {
        noResults.classList.remove('hidden');
      } else {
        noResults.classList.add('hidden');
      }
    }
  }

  filterPills.forEach(pill => {
    pill.addEventListener('click', function() {
      filterPills.forEach(p => {
        p.classList.remove('bg-indigo-600', 'text-white', 'active');
        p.classList.add('bg-zinc-100', 'dark:bg-zinc-700/70', 'text-zinc-700', 'dark:text-zinc-200');
      });
      this.classList.remove('bg-zinc-100', 'dark:bg-zinc-700/70', 'text-zinc-700', 'dark:text-zinc-200');
      this.classList.add('bg-indigo-600', 'text-white', 'active');

      activeFilter = this.dataset.filter;
      applyCardFilters();
    });
  });

  if (playbookSearch) {
    playbookSearch.addEventListener('input', function() {
      searchQuery = this.value.toLowerCase().trim();
      applyCardFilters();
    });
  }

  // Form submit validation: ensure at least one plugin is selected
  const form = document.getElementById('playbook-form');
  if (form) {
    form.addEventListener('submit', function(e) {
      const checkedCount = document.querySelectorAll('#plugin-checklist-container input[type="checkbox"]:checked').length;
      if (checkedCount === 0) {
        e.preventDefault();
        if (typeof toast === 'function') {
          toast({
            title: gettext('Plugins required'),
            content: gettext('Please select at least one Volatility plugin for this playbook.'),
            type: 'warning'
          });
        }
      }
    });
  }
});
})();

// Automation pack import (P4): validate with a dry run, confirm, then import
(function () {
  const input = document.getElementById('pack-import-input');
  if (!input) return;

  function summary(report) {
    const c = report.created;
    const parts = [
      interpolate(gettext('%(count)s playbook(s)'), { count: c.playbooks }, true),
      interpolate(gettext('%(count)s watchlist(s)'), { count: c.watchlists }, true),
    ];
    if (c.hunting_rules || c.suppressions) {
      parts.push(
        interpolate(gettext('%(count)s hunting rule(s)'), { count: c.hunting_rules }, true),
        interpolate(gettext('%(count)s suppression(s)'), { count: c.suppressions }, true)
      );
    }
    let text = parts.join(', ');
    if (report.skipped.length) text += '\n' + interpolate(gettext('Skipped: %(items)s'), { items: report.skipped.join('; ') }, true);
    if (report.errors.length) text += '\n' + interpolate(gettext('Rejected: %(items)s'), { items: report.errors.join('; ') }, true);
    return text;
  }

  async function send(pack, dryRun) {
    const resp = await fetch(input.dataset.importUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRFToken': input.dataset.csrf },
      body: JSON.stringify({ pack: pack, dry_run: dryRun }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.errors || data.detail || `HTTP ${resp.status}`);
    return data;
  }

  input.addEventListener('change', async function () {
    const gettext = typeof window.gettext === 'function' ? window.gettext : function (s) { return s; };
    const interpolate = typeof window.interpolate === 'function'
      ? window.interpolate
      : function (fmt, obj, named) {
          if (named) return fmt.replace(/%\(\w+\)s/g, function (m) { return String(obj[m.slice(2, -2)]); });
          let i = 0;
          return fmt.replace(/%s/g, function () { return String(obj[i++]); });
        };
    const file = input.files && input.files[0];
    input.value = '';
    if (!file) return;
    try {
      const pack = JSON.parse(await file.text());
      const preview = await send(pack, true);
      const c = preview.created;
      if (!(c.playbooks || c.watchlists || c.hunting_rules || c.suppressions)) {
        window.alert(interpolate(gettext('Nothing to import from %(name)s.\n\n%(summary)s'), { name: file.name, summary: summary(preview) }, true));
        return;
      }
      if (!window.confirm(interpolate(gettext('Import %(name)s?\n\nWill create: %(summary)s'), { name: file.name, summary: summary(preview) }, true))) return;
      const report = await send(pack, false);
      window.alert(interpolate(gettext('Imported: %(summary)s'), { summary: summary(report) }, true));
      window.location.reload();
    } catch (err) {
      window.alert(interpolate(gettext('Automation pack not imported: %(error)s'), { error: err.message }, true));
    }
  });
})();
