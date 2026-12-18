(function () {
"use strict";

var gettext = typeof window.gettext === "function" ? window.gettext : function (s) { return s; };
var ngettext = typeof window.ngettext === "function" ? window.ngettext : function (s, p, n) { return n === 1 ? s : p; };
var interpolate =
    typeof window.interpolate === "function"
        ? window.interpolate
        : function (fmt, obj, named) {
            if (!named) return fmt;
            return fmt.replace(/%\(([^)]+)\)s/g, function (_, k) {
                return obj[k];
            });
        };

function escapeJsAttr(value) {
    return String(value == null ? '' : value)
        .replace(/\\/g, '\\\\')
        .replace(/'/g, "\\'");
}

function orochiEscapeHtml(value) {
    if (value === null || value === undefined) return '';
    return String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
}
window.orochiEscapeHtml = orochiEscapeHtml;

function orochiSafeColor(value, fallback = '#71717a') {
    if (typeof value === 'string' && /^#[0-9a-fA-F]{3,8}$/.test(value.trim())) {
        return value.trim();
    }
    return fallback;
}
window.orochiSafeColor = orochiSafeColor;

class OrochiPlugin extends HTMLElement {
    set data(plugin) {
        const esc = orochiEscapeHtml;
        const lockBadge = plugin.can_execute === false
            ? `<span class="ml-auto text-[10px] font-semibold text-zinc-400 dark:text-zinc-500 px-1.5 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800/80 border border-zinc-200 dark:border-zinc-700/80 shrink-0" title="${esc(interpolate(gettext("Execution restricted: requires %(role)s role"), { role: plugin.min_role || gettext("higher") }, true))}"><i class="fas fa-lock text-[9px] mr-1 text-rose-400"></i>${esc(plugin.min_role || '')}</span>`
            : '';

        this.innerHTML = `
        <li class="group mb-1">
            <label class="flex items-center py-1.5 px-2.5 rounded-lg hover:bg-zinc-100 dark:hover:bg-zinc-700/60 transition-colors cursor-pointer border border-transparent hover:border-zinc-300 dark:hover:border-zinc-600" for="plugin_radio_${esc(plugin.name)}" data-plugin="${esc(plugin.name)}" title="${esc(plugin.comment || '')}">
                <div class="relative flex items-center justify-center w-4 h-4 mr-2.5 shrink-0">
                    <input type="radio" id="plugin_radio_${esc(plugin.name)}" name="plugin_radio" class="peer sr-only" value="${esc(plugin.name)}">
                    <div class="w-4 h-4 border border-zinc-400 dark:border-zinc-500 rounded-full bg-white dark:bg-zinc-800 peer-checked:border-[5px] peer-checked:border-blue-600 transition-all shadow-inner"></div>
                </div>
                <span class="text-xs font-medium text-zinc-700 dark:text-zinc-200 group-hover:text-zinc-900 dark:group-hover:text-white transition-colors break-all cursor-pointer m-0">${esc(plugin.name)}</span>
                ${lockBadge}
            </label>
        </li>`;
    }
}
customElements.define('orochi-plugin', OrochiPlugin);

class OrochiDump extends HTMLElement {
    set data(dump) {
        const esc = orochiEscapeHtml;
        const safeIndex = esc(dump.index);
        const safeUrlIndex = encodeURIComponent(String(dump.index || ''));
        const safeName = esc(dump.name);
        const safeColor = orochiSafeColor(dump.color);
        const isReadOnly = dump.isReadOnly || false;

        let osIcon = '<i class="fas fa-robot text-zinc-400"></i>';
        if (dump.operating_system === 'Linux') osIcon = '<i class="fab fa-linux text-amber-500"></i>';
        else if (dump.operating_system === 'Windows') osIcon = '<i class="fab fa-windows text-blue-500"></i>';
        else if (dump.operating_system === 'Mac') osIcon = '<i class="fab fa-apple text-zinc-400"></i>';

        let statusBox = '';
        if (![2, 5, 6].includes(dump.status)) {
            statusBox = `
                <input type="checkbox" class="peer sr-only" id="checkbox_${safeIndex}" />
                <div class="color_box flex items-center justify-center w-4 h-4 border-2 rounded transition-all shadow-sm" style="--dump-color: ${safeColor}; border-color: var(--dump-color);">
                    <i class="check_icon fas fa-check text-white text-[9px] opacity-0 transition-all pointer-events-none drop-shadow-sm"></i>
                </div>`;
        } else {
            statusBox = `
                <input type="checkbox" disabled class="sr-only" id="checkbox_${safeIndex}" />
                <div class="w-4 h-4 border-2 rounded opacity-40 shadow-inner" style="border-color: ${safeColor}; background-color: transparent;"></div>`;
        }

        let actionButtons = `
            <li>
                <a href="#" class="flex items-center px-3 py-1.5 hover:bg-zinc-50 dark:hover:bg-zinc-700/60 hover:text-zinc-900 dark:hover:text-white transition-colors hex-index"
                   hx-get="/hex_view/${safeUrlIndex}"
                   hx-target="#modal-update .modal-content"
                   onclick="document.getElementById('modal-update').classList.remove('hidden'); document.getElementById('modal-update').classList.add('flex')">
                    <i class="fas fa-asterisk w-4 text-zinc-400 mr-2 text-xs"></i> ${esc(gettext("Hex View"))}
                </a>
            </li>
            <li>
                <a href="#" class="flex items-center px-3 py-1.5 hover:bg-zinc-50 dark:hover:bg-zinc-700/60 hover:text-zinc-900 dark:hover:text-white transition-colors" onclick="document.getElementById('modal-update').classList.remove('hidden'); document.getElementById('modal-update').classList.add('flex')" hx-get="/info?index=${safeUrlIndex}" hx-target="#modal-update .modal-content">
                    <i class="fas fa-circle-info w-4 text-blue-500 mr-2 text-xs"></i> ${esc(gettext("Info"))}
                </a>
            </li>`;

        if (!isReadOnly) {
            const reloadSuccessTitle = esc(escapeJsAttr(gettext("Operation successful!")));
            const reloadErrorTitle = esc(escapeJsAttr(gettext("Operation error!")));
            const reloadErrorFallback = esc(escapeJsAttr(gettext("Error reloading symbols.")));
            actionButtons += `
                <li>
                    <a href="#" class="flex items-center px-3 py-1.5 hover:bg-zinc-50 dark:hover:bg-zinc-700/60 hover:text-zinc-900 dark:hover:text-white transition-colors" onclick="document.getElementById('modal-update').classList.remove('hidden'); document.getElementById('modal-update').classList.add('flex')" hx-get="/edit?index=${safeUrlIndex}" hx-target="#modal-update .modal-content">
                        <i class="fas fa-pen w-4 text-amber-500 mr-2 text-xs"></i> ${esc(gettext("Edit"))}
                    </a>
                </li>
                <li>
                    <a href="#" class="flex items-center px-3 py-1.5 hover:bg-rose-50 dark:hover:bg-rose-950/30 text-rose-600 dark:text-rose-400 transition-colors remove-index" data-index="${safeIndex}">
                        <i class="fas fa-trash w-4 text-rose-500 mr-2 text-xs"></i> ${esc(gettext("Delete"))}
                    </a>
                </li>`;

            if (dump.status === 6) {
                actionButtons += `
                    <li>
                        <a href="#" class="flex items-center px-3 py-1.5 hover:bg-zinc-50 dark:hover:bg-zinc-700/60 hover:text-zinc-900 dark:hover:text-white transition-colors" onclick="document.getElementById('modal-update').classList.remove('hidden'); document.getElementById('modal-update').classList.add('flex')" hx-get="/banner_symbols?index=${safeUrlIndex}" hx-target="#modal-update .modal-content">
                            <i class="fas fa-cloud-arrow-down w-4 text-blue-500 mr-2 text-xs"></i> ${esc(gettext("Download Symbols"))}
                        </a>
                    </li>
                    <li>
                        <a href="#" class="flex items-center px-3 py-1.5 hover:bg-zinc-50 dark:hover:bg-zinc-700/60 hover:text-zinc-900 dark:hover:text-white transition-colors"
                            hx-get="/api/dumps/${safeUrlIndex}/reload_symbols"
                            hx-confirm="${esc(gettext("Are you sure you want to reload symbols?"))}"
                            hx-swap="none"
                            hx-on:htmx:after-request="
                              if(event.detail.successful) {
                                  toast({title: '${reloadSuccessTitle}', content: JSON.parse(event.detail.xhr.response).message, type: 'success'});
                                  selectedPlugin = null;
                                  if (typeof updateSidebar === 'function') updateSidebar();
                              } else {
                                  toast({title: '${reloadErrorTitle}', content: JSON.parse(event.detail.xhr.response).errors || '${reloadErrorFallback}', type: 'error'});
                              }">
                            <i class="fas fa-arrows-rotate w-4 text-blue-500 mr-2 text-xs"></i> ${esc(gettext("Reload Symbols"))}
                        </a>
                    </li>`;
            } else if (dump.status === 2) {
                actionButtons += `
                    <li>
                        <span class="flex items-center px-3 py-1.5 text-amber-500 text-xs">
                            <i class="fas fa-file-zipper animate-pulse w-4 mr-2"></i> ${esc(gettext("Unzipping..."))}
                        </span>
                    </li>`;
            } else if (dump.status === 5) {
                actionButtons += `
                    <li>
                        <a href="#" class="flex items-center px-3 py-1.5 hover:bg-rose-50 dark:hover:bg-rose-950/30 text-rose-600 dark:text-rose-400 transition-colors error-index btn-log" data-log="${esc(dump.description)}">
                            <i class="fas fa-triangle-exclamation w-4 text-rose-500 mr-2 text-xs"></i> ${esc(gettext("View Error"))}
                        </a>
                    </li>`;
            }
            else if (dump.has_auto) {
                actionButtons += `
                    <li>
                        <a href="#" class="flex items-center px-3 py-1.5 hover:bg-zinc-50 dark:hover:bg-zinc-700/60 hover:text-zinc-900 dark:hover:text-white transition-colors"
                            hx-get="/restart?index=${safeUrlIndex}"
                            hx-target="#modal-update .modal-content"
                            onclick="document.getElementById('modal-update').classList.remove('hidden'); document.getElementById('modal-update').classList.add('flex')">
                            <i class="fas fa-rotate-left w-4 text-blue-500 mr-2 text-xs"></i> ${esc(gettext("Restart Auto Plugin"))}
                        </a>
                    </li>`;
            }
        }

        const downloadPath = dump.upload ? (dump.upload.startsWith('/') ? dump.upload : `/media/${dump.upload}`) : '';
        if (downloadPath) {
            actionButtons += `
            <li>
                <a href="#" class="flex items-center px-3 py-1.5 hover:bg-zinc-50 dark:hover:bg-zinc-700/60 hover:text-zinc-900 dark:hover:text-white transition-colors download_obj download-index" data-path="${esc(downloadPath)}">
                    <i class="fas fa-file-arrow-down w-4 text-zinc-400 mr-2 text-xs"></i> ${esc(gettext("Download Dump"))}
                </a>
            </li>`;
        }

        this.innerHTML = `
        <li class="group">
            <form action="#">
                <div class="dump_container flex items-center justify-between py-1.5 px-2.5 rounded-lg hover:bg-zinc-100 dark:hover:bg-zinc-700/60 transition-colors border border-transparent hover:border-zinc-300 dark:hover:border-zinc-600 group w-full" data-index="${safeIndex}" data-color="${safeColor}" style="--dump-color: ${safeColor};">
                    <label class="flex items-center flex-1 min-w-0 cursor-pointer m-0" for="checkbox_${safeIndex}">
                        <div class="relative flex items-center justify-center w-4 h-4 mr-2.5 shrink-0">
                            ${statusBox}
                        </div>
                        <div class="flex items-center text-xs mr-2 shrink-0">
                            ${osIcon}
                        </div>
                        <abbr title="${safeName}" class="dump_title text-xs font-medium text-zinc-700 dark:text-zinc-200 group-hover:text-zinc-900 dark:group-hover:text-white transition-colors truncate no-underline block w-full max-w-[140px]">${safeName}</abbr>
                    </label>
                    <div class="relative group/dropdown ml-1.5 shrink-0 opacity-0 group-hover:opacity-100 transition-opacity" style="overflow: visible;">
                        <button type="button" class="text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 p-1 rounded transition-colors" data-toggle="tooltip" data-placement="top" title="${esc(gettext("Actions"))}">
                            <i class="fas fa-ellipsis-vertical px-1 text-xs"></i>
                        </button>
                        <div class="absolute right-0 mt-1 w-48 bg-white dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-xl shadow-xl opacity-0 invisible group-hover/dropdown:opacity-100 group-hover/dropdown:visible transition-all z-50">
                            <ul class="py-1 text-xs text-zinc-700 dark:text-zinc-200">
                                ${actionButtons}
                            </ul>
                        </div>
                    </div>
                </div>
            </form>
        </li>`;
    }
}
customElements.define('orochi-dump', OrochiDump);

class OrochiDumpFolder extends HTMLElement {
    set data(folder) {
        const esc = orochiEscapeHtml;
        const safeFolderName = esc(folder.folder_name);
        this.innerHTML = `
        <div class="mb-2">
            <button class="flex items-center w-full text-left text-xs font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400 hover:text-zinc-800 dark:hover:text-zinc-200 py-1.5 px-2 rounded-lg hover:bg-zinc-100 dark:hover:bg-zinc-700/60 transition-colors" type="button" data-collapse-toggle="collapse_${safeFolderName}" aria-expanded="false" aria-controls="collapse_${safeFolderName}">
                <i class="fas fa-folder mr-2 text-amber-500"></i>${safeFolderName}
            </button>
            <ul class="hidden ml-2 pl-2 border-l border-zinc-200 dark:border-zinc-700 mt-1 space-y-1" id="collapse_${safeFolderName}">
                <div id="folder_${safeFolderName}">
                    <orochi-dump></orochi-dump>
                </div>
            </ul>
        </div>`;

        // Pass the dump data to the inner orochi-dump component
        const dumpEl = this.querySelector('orochi-dump');
        dumpEl.data = folder;
    }
}
customElements.define('orochi-dump-folder', OrochiDumpFolder);

class OrochiJsonModal extends HTMLElement {
    set data(opts) {
        const esc = orochiEscapeHtml;
        const title = esc(opts.title || gettext('JSON Report'));
        const errors = opts.data && opts.data.errors;
        const jsonData = opts.data;

        let bodyContent = '';
        if (errors) {
            bodyContent = `<div class="p-4 text-sm rounded-xl bg-rose-50 text-rose-700 dark:bg-rose-950/30 dark:text-rose-300 border border-rose-200 dark:border-rose-900/50 m-4" role="alert">${esc(errors)}</div>`;
        } else {
            bodyContent = `<div class="js-received" style="width: 100%; height: 60vh;"></div>`;
        }

        this.innerHTML = `
        <div class="flex items-center justify-between p-4 md:p-5 border-b border-zinc-200 dark:border-zinc-700 rounded-t">
            <h5 class="text-lg font-bold text-zinc-900 dark:text-white flex items-center gap-2">
                <i class="fas fa-code text-blue-500"></i> ${title}
            </h5>
            <button type="button" class="text-zinc-400 hover:bg-zinc-100 dark:hover:bg-zinc-700 hover:text-zinc-900 dark:hover:text-white rounded-lg text-sm w-8 h-8 inline-flex items-center justify-center transition-colors cursor-pointer" onclick="document.getElementById('modal-update').classList.add('hidden'); document.getElementById('modal-update').classList.remove('flex')" aria-label="${esc(gettext('Close'))}">
                <svg class="w-3 h-3" aria-hidden="true" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 14 14">
                    <path stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="m1 1 6 6m0 0 6 6M7 7l6-6M7 7l-6 6"/>
                </svg>
            </button>
        </div>
        <div class="p-4 md:p-5">
            ${bodyContent}
        </div>
        <div class="flex items-center justify-end p-4 md:p-5 border-t border-zinc-200 dark:border-zinc-700 rounded-b">
            <button type="button" class="px-4 py-2 text-sm font-medium text-zinc-700 dark:text-zinc-200 bg-zinc-100 dark:bg-zinc-700 hover:bg-zinc-200 dark:hover:bg-zinc-600 rounded-lg transition-colors cursor-pointer" onclick="document.getElementById('modal-update').classList.add('hidden'); document.getElementById('modal-update').classList.remove('flex')">${esc(gettext('Close'))}</button>
        </div>`;

        if (!errors) {
            const container = this.querySelector('.js-received');
            const editorOptions = {
                mode: 'code',
                modes: ['text', 'code', 'view'],
                onEditable: function (node) {
                    if (!node.path) { return false; }
                }
            };
            const jsonEditor = new JSONEditor(container, editorOptions);
            jsonEditor.set(jsonData);
        }
    }
}
customElements.define('orochi-json-modal', OrochiJsonModal);


/* ==========================================================================
   Autocomplete & Folder Utilities
   ========================================================================== */

function getCsrfToken() {
    const input = document.querySelector('input[name="csrfmiddlewaretoken"]');
    if (input && input.value) return input.value;
    const cookie = document.cookie.split('; ').find(row => row.startsWith('csrftoken='));
    return cookie ? cookie.split('=')[1] : '';
}
window.getCsrfToken = getCsrfToken;

// Generic helper to ensure an entity (folder, host, case) exists in the database before form submission
async function ensureEntityCreated(endpoint, entityName, knownSetKey, label) {
    if (!entityName || typeof entityName !== 'string' || !entityName.trim()) {
        return null;
    }
    const name = entityName.trim();
    const token = getCsrfToken();
    try {
        const res = await fetch(endpoint, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRFToken': token
            },
            body: JSON.stringify({ name: name })
        });
        if (res.status === 201 || res.status === 200 || res.status === 400) {
            if (knownSetKey && window[knownSetKey]) {
                window[knownSetKey].add(name);
            }
            return name;
        }
    } catch (err) {
        console.warn(`Error ensuring ${label} created:`, err);
    }
    return name;
}
window.ensureEntityCreated = ensureEntityCreated;

// Ensures a folder is created in the database before dump creation/editing
function ensureFolderCreated(folderName) {
    return ensureEntityCreated('/api/folders/', folderName, 'knownFolders', 'folder');
}
window.ensureFolderCreated = ensureFolderCreated;

// Ensures a host is created in the database before dump creation/editing
function ensureHostCreated(hostName) {
    return ensureEntityCreated('/api/hosts/', hostName, 'knownHosts', 'host');
}
window.ensureHostCreated = ensureHostCreated;

// Ensures a case is created in the database before evidence creation
function ensureCaseCreated(caseName) {
    return ensureEntityCreated('/api/cases/', caseName, 'knownCases', 'case');
}
window.ensureCaseCreated = ensureCaseCreated;

// Rich entity autocomplete with existing item picker & new item creator (used by folders & hosts)
function setupEntityAutocomplete(options) {
    const {
        inputId,
        datalistId,
        entityName,
        entityNameLower,
        labels,
        iconClass,
        iconColorClass,
        createIconClass,
        apiEndpoint,
        ensureCreatedFn,
        windowKnownKey
    } = options;
    const itemLabels = Object.assign({
        pickExisting: `Pick Existing ${entityName}`,
        newBadge: `New ${entityName}`,
        createAction: `Create ${entityNameLower} "%(name)s"`,
        creatingStatus: `Creating ${entityNameLower} "%(name)s"...`,
        createdStatus: `${entityName} "%(name)s" created`,
        willCreateHint: `New ${entityNameLower} "%(name)s" will be created`
    }, labels || {});

    const input = document.getElementById(inputId);
    const datalist = document.getElementById(datalistId);
    if (!input) return;
    const initKey = `${entityNameLower}AutocompleteInit`;
    if (input.dataset[initKey]) return;
    input.dataset[initKey] = 'true';

    const wrapper = document.createElement('div');
    wrapper.className = 'relative w-full';
    input.parentNode.insertBefore(wrapper, input);
    wrapper.appendChild(input);

    // Feedback badge container below input
    const badge = document.createElement('div');
    badge.className = 'mt-1.5 hidden items-center gap-1.5 text-xs transition-all';
    wrapper.parentNode.insertBefore(badge, wrapper.nextSibling);

    const dropdown = document.createElement('ul');
    dropdown.className = 'absolute z-50 w-full bg-white dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-xl shadow-xl mt-1 hidden max-h-56 overflow-y-auto text-xs py-1 divide-y divide-zinc-100 dark:divide-zinc-700/60';
    wrapper.appendChild(dropdown);

    const knownItems = new Set();
    if (datalist) {
        Array.from(datalist.options).forEach(opt => {
            if (opt.value && opt.value.trim()) knownItems.add(opt.value.trim());
        });
    }

    window[windowKnownKey] = window[windowKnownKey] || new Set();
    knownItems.forEach(item => window[windowKnownKey].add(item));

    // Refresh items from API in background
    fetch(apiEndpoint)
        .then(res => res.ok ? res.json() : [])
        .then(items => {
            if (Array.isArray(items)) {
                items.forEach(item => {
                    const name = typeof item === 'string' ? item : (item.name || '');
                    if (name.trim()) {
                        knownItems.add(name.trim());
                        window[windowKnownKey].add(name.trim());
                    }
                });
            }
        })
        .catch(() => { });

    let activeIndex = -1;

    function showFeedback(text, isError = false) {
        badge.dataset.state = isError ? 'error' : 'created';
        badge.className = `mt-1.5 flex items-center gap-1.5 text-xs ${isError ? 'text-rose-500' : 'text-emerald-600 dark:text-emerald-400 font-medium'}`;
        badge.innerHTML = isError
            ? `<i class="fas fa-exclamation-circle"></i> <span>${orochiEscapeHtml(text)}</span>`
            : `<i class="fas fa-check-circle text-emerald-500"></i> <span>${orochiEscapeHtml(text)}</span>`;
        setTimeout(() => {
            badge.dataset.state = '';
            badge.className = 'mt-1.5 hidden items-center gap-1.5 text-xs transition-all';
        }, 3500);
    }

    async function selectAndCreate(name, isNew) {
        input.value = name;
        dropdown.classList.add('hidden');

        if (isNew) {
            badge.dataset.state = 'creating';
            badge.className = 'mt-1.5 flex items-center gap-1.5 text-xs text-blue-600 dark:text-blue-400 font-medium';
            const creatingText = interpolate(itemLabels.creatingStatus, { name: orochiEscapeHtml(name) }, true);
            badge.innerHTML = `<svg class="animate-spin h-3.5 w-3.5" viewBox="0 0 24 24"><circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4" fill="none"></circle><path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8v8H4z"></path></svg> <span>${creatingText}</span>`;

            await ensureCreatedFn(name);
            knownItems.add(name);
            if (window[windowKnownKey]) window[windowKnownKey].add(name);
            showFeedback(interpolate(itemLabels.createdStatus, { name: name }, true));
        } else {
            badge.dataset.state = '';
            badge.className = 'mt-1.5 hidden items-center gap-1.5 text-xs transition-all';
        }
    }

    function renderDropdown() {
        dropdown.innerHTML = '';
        activeIndex = -1;
        const rawVal = input.value.trim();
        const lowerVal = rawVal.toLowerCase();

        const optionsArray = Array.from(knownItems).sort((a, b) => a.localeCompare(b));
        const matching = optionsArray.filter(opt => opt.toLowerCase().includes(lowerVal));
        const exactMatch = optionsArray.some(opt => opt.toLowerCase() === lowerVal);

        if (optionsArray.length > 0 && matching.length > 0) {
            const header = document.createElement('li');
            header.className = 'px-3 py-1 text-[10px] font-bold uppercase tracking-wider text-zinc-400 dark:text-zinc-500 bg-zinc-50/80 dark:bg-zinc-800/80 sticky top-0 flex items-center justify-between';
            const availableLabel = interpolate(ngettext("%(count)s available", "%(count)s available", matching.length), { count: matching.length }, true);
            header.innerHTML = `<span><i class="${iconClass} mr-1 ${iconColorClass}"></i> ${orochiEscapeHtml(itemLabels.pickExisting)}</span><span class="text-[10px] font-normal">${orochiEscapeHtml(availableLabel)}</span>`;
            dropdown.appendChild(header);
        }

        const selectLabel = orochiEscapeHtml(gettext("Select"));
        matching.forEach(opt => {
            const li = document.createElement('li');
            li.className = `${entityNameLower}-opt-item px-3.5 py-2 hover:bg-zinc-100 dark:hover:bg-zinc-700/70 cursor-pointer text-zinc-900 dark:text-zinc-100 transition-colors flex items-center justify-between group`;

            let labelHtml = orochiEscapeHtml(opt);
            if (lowerVal) {
                const matchIdx = opt.toLowerCase().indexOf(lowerVal);
                if (matchIdx !== -1) {
                    labelHtml = orochiEscapeHtml(opt.substring(0, matchIdx)) +
                        '<strong class="text-blue-600 dark:text-blue-400 underline font-semibold">' +
                        orochiEscapeHtml(opt.substring(matchIdx, matchIdx + lowerVal.length)) +
                        '</strong>' +
                        orochiEscapeHtml(opt.substring(matchIdx + lowerVal.length));
                }
            }

            li.innerHTML = `
                <span class="flex items-center gap-2">
                    <i class="${iconClass} ${iconColorClass} text-xs"></i>
                    <span>${labelHtml}</span>
                </span>
                <span class="text-[10px] text-zinc-400 opacity-0 group-hover:opacity-100 transition-opacity">${selectLabel}</span>
            `;

            li.onmousedown = (e) => {
                e.preventDefault();
                selectAndCreate(opt, false);
            };
            dropdown.appendChild(li);
        });

        // Show "Create ..." option if user typed something that doesn't match an existing item exactly
        if (rawVal && !exactMatch) {
            const createLi = document.createElement('li');
            createLi.className = `create-${entityNameLower}-item px-3.5 py-2.5 bg-blue-50/70 dark:bg-blue-950/40 hover:bg-blue-100 dark:hover:bg-blue-900/60 text-blue-600 dark:text-blue-400 cursor-pointer transition-colors flex items-center justify-between font-medium`;
            const createText = interpolate(itemLabels.createAction, { name: `<strong>${orochiEscapeHtml(rawVal)}</strong>` }, true);
            createLi.innerHTML = `
                <span class="flex items-center gap-2">
                    <i class="${createIconClass} text-blue-500 text-sm"></i>
                    <span>${createText}</span>
                </span>
                <span class="text-[10px] font-bold uppercase tracking-wider bg-blue-100 dark:bg-blue-800 text-blue-700 dark:text-blue-200 px-2 py-0.5 rounded-full shadow-2xs">${orochiEscapeHtml(itemLabels.newBadge)}</span>
            `;
            createLi.onmousedown = async (e) => {
                e.preventDefault();
                await selectAndCreate(rawVal, true);
            };
            dropdown.appendChild(createLi);
        }

        if (dropdown.children.length === 0) {
            dropdown.classList.add('hidden');
        } else {
            dropdown.classList.remove('hidden');
        }

        // Live helper badge if typing a new non-existing entity
        if (rawVal && !exactMatch) {
            badge.dataset.state = 'hint';
            badge.className = 'mt-1.5 flex items-center gap-1.5 text-xs text-blue-600 dark:text-blue-400 font-medium';
            const hintText = interpolate(itemLabels.willCreateHint, { name: `<strong>${orochiEscapeHtml(rawVal)}</strong>` }, true);
            badge.innerHTML = `<i class="fas fa-circle-plus text-blue-500 text-xs"></i> <span>${hintText}</span>`;
        } else if ((!rawVal || exactMatch) && badge.dataset.state !== 'created' && badge.dataset.state !== 'creating') {
            badge.dataset.state = '';
            badge.className = 'mt-1.5 hidden items-center gap-1.5 text-xs transition-all';
        }
    }

    input.addEventListener('focus', renderDropdown);
    input.addEventListener('input', renderDropdown);

    input.addEventListener('blur', () => {
        setTimeout(() => {
            dropdown.classList.add('hidden');
            const val = input.value.trim();
            if (val && !knownItems.has(val)) {
                badge.dataset.state = 'hint';
                badge.className = 'mt-1.5 flex items-center gap-1.5 text-xs text-blue-600 dark:text-blue-400 font-medium';
                const hintText = interpolate(itemLabels.willCreateHint, { name: `<strong>${orochiEscapeHtml(val)}</strong>` }, true);
                badge.innerHTML = `<i class="fas fa-circle-plus text-blue-500 text-xs"></i> <span>${hintText}</span>`;
            } else if ((!val || knownItems.has(val)) && badge.dataset.state !== 'created' && badge.dataset.state !== 'creating') {
                badge.dataset.state = '';
                badge.className = 'mt-1.5 hidden items-center gap-1.5 text-xs transition-all';
            }
        }, 200);
    });

    // Keyboard navigation
    input.addEventListener('keydown', (e) => {
        const items = dropdown.querySelectorAll('li:not(.sticky)');
        if (dropdown.classList.contains('hidden') || items.length === 0) {
            if (e.key === 'ArrowDown') {
                renderDropdown();
            }
            return;
        }

        if (e.key === 'ArrowDown') {
            e.preventDefault();
            activeIndex = (activeIndex + 1) % items.length;
            updateHighlight(items);
        } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            activeIndex = (activeIndex - 1 + items.length) % items.length;
            updateHighlight(items);
        } else if (e.key === 'Enter') {
            if (activeIndex >= 0 && activeIndex < items.length) {
                e.preventDefault();
                items[activeIndex].dispatchEvent(new MouseEvent('mousedown'));
            }
        } else if (e.key === 'Escape') {
            dropdown.classList.add('hidden');
        }
    });

    function updateHighlight(items) {
        items.forEach((item, idx) => {
            if (idx === activeIndex) {
                item.classList.add('bg-zinc-100', 'dark:bg-zinc-700/80');
                item.scrollIntoView({ block: 'nearest' });
            } else {
                item.classList.remove('bg-zinc-100', 'dark:bg-zinc-700/80');
            }
        });
    }

    document.addEventListener('click', (e) => {
        if (!wrapper.contains(e.target)) {
            dropdown.classList.add('hidden');
        }
    });

    input.removeAttribute('list');
}
window.setupEntityAutocomplete = setupEntityAutocomplete;

// Rich folder autocomplete with existing folder picker & new folder creator
function setupFolderAutocomplete(inputId, datalistId) {
    return setupEntityAutocomplete({
        inputId: inputId,
        datalistId: datalistId,
        entityName: 'Folder',
        entityNameLower: 'folder',
        labels: {
            pickExisting: gettext('Pick Existing Folder'),
            newBadge: gettext('New Folder'),
            createAction: gettext('Create folder "%(name)s"'),
            creatingStatus: gettext('Creating folder "%(name)s"...'),
            createdStatus: gettext('Folder "%(name)s" created'),
            willCreateHint: gettext('New folder "%(name)s" will be created')
        },
        iconClass: 'fas fa-folder',
        iconColorClass: 'text-amber-500',
        createIconClass: 'fas fa-folder-plus',
        apiEndpoint: '/api/folders/',
        ensureCreatedFn: ensureFolderCreated,
        windowKnownKey: 'knownFolders'
    });
}
window.setupFolderAutocomplete = setupFolderAutocomplete;

// Rich host autocomplete with existing host picker & new host creator
function setupHostAutocomplete(inputId, datalistId) {
    return setupEntityAutocomplete({
        inputId: inputId,
        datalistId: datalistId,
        entityName: 'Host',
        entityNameLower: 'host',
        labels: {
            pickExisting: gettext('Pick Existing Host'),
            newBadge: gettext('New Host'),
            createAction: gettext('Create host "%(name)s"'),
            creatingStatus: gettext('Creating host "%(name)s"...'),
            createdStatus: gettext('Host "%(name)s" created'),
            willCreateHint: gettext('New host "%(name)s" will be created')
        },
        iconClass: 'fas fa-server',
        iconColorClass: 'text-indigo-500',
        createIconClass: 'fas fa-server',
        apiEndpoint: '/api/hosts/',
        ensureCreatedFn: ensureHostCreated,
        windowKnownKey: 'knownHosts'
    });
}
window.setupHostAutocomplete = setupHostAutocomplete;

// Rich case autocomplete with existing case picker & new case creator
function setupCaseAutocomplete(inputId, datalistId) {
    return setupEntityAutocomplete({
        inputId: inputId,
        datalistId: datalistId,
        entityName: 'Case',
        entityNameLower: 'case',
        labels: {
            pickExisting: gettext('Pick Existing Case'),
            newBadge: gettext('New Case'),
            createAction: gettext('Create case "%(name)s"'),
            creatingStatus: gettext('Creating case "%(name)s"...'),
            createdStatus: gettext('Case "%(name)s" created'),
            willCreateHint: gettext('New case "%(name)s" will be created')
        },
        iconClass: 'fas fa-briefcase',
        iconColorClass: 'text-purple-500',
        createIconClass: 'fas fa-folder-plus',
        apiEndpoint: '/api/cases/',
        ensureCreatedFn: ensureCaseCreated,
        windowKnownKey: 'knownCases'
    });
}
window.setupCaseAutocomplete = setupCaseAutocomplete;

// Generic autocomplete for datalists (delegates to folder, host, or case when appropriate)
function setupAutocomplete(inputId, datalistId) {
    if (inputId === 'id_folder') {
        return setupFolderAutocomplete(inputId, datalistId);
    }
    if (inputId === 'id_host') {
        return setupHostAutocomplete(inputId, datalistId);
    }
    if (inputId === 'id_case') {
        return setupCaseAutocomplete(inputId, datalistId);
    }

    const input = document.getElementById(inputId);
    const datalist = document.getElementById(datalistId);
    if (!input || !datalist) return;
    if (input.dataset.autocompleteInit) return;
    input.dataset.autocompleteInit = 'true';

    const wrapper = document.createElement('div');
    wrapper.className = 'relative w-full';
    input.parentNode.insertBefore(wrapper, input);
    wrapper.appendChild(input);

    const dropdown = document.createElement('ul');
    dropdown.className = 'absolute z-50 w-full bg-white dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-xl shadow-xl mt-1 hidden max-h-48 overflow-y-auto text-xs py-1 divide-y divide-zinc-100 dark:divide-zinc-700/60';
    wrapper.appendChild(dropdown);

    const options = Array.from(datalist.options).map(opt => opt.value);

    function showDropdown() {
        dropdown.innerHTML = '';
        const val = input.value.toLowerCase().trim();
        const filtered = options.filter(opt => opt.toLowerCase().includes(val));

        if (filtered.length === 0) {
            dropdown.classList.add('hidden');
            return;
        }

        const selectLabel = orochiEscapeHtml(gettext('Select'));
        filtered.forEach(opt => {
            const li = document.createElement('li');
            li.className = 'px-3.5 py-2 hover:bg-zinc-100 dark:hover:bg-zinc-700/70 cursor-pointer text-zinc-900 dark:text-zinc-100 transition-colors flex items-center justify-between';
            li.innerHTML = `<span>${orochiEscapeHtml(opt)}</span><span class="text-[10px] text-zinc-400">${selectLabel}</span>`;
            li.onmousedown = (e) => {
                e.preventDefault();
                input.value = opt;
                dropdown.classList.add('hidden');
            };
            dropdown.appendChild(li);
        });
        dropdown.classList.remove('hidden');
    }

    input.addEventListener('focus', showDropdown);
    input.addEventListener('input', showDropdown);
    input.addEventListener('blur', () => dropdown.classList.add('hidden'));
    input.removeAttribute('list');
}
window.setupAutocomplete = setupAutocomplete;
})();
