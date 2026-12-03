function Initialize-JintEngine {
    [CmdletBinding()]
    param (
        [string]$BaseScriptRoot,
        [string]$InvocationScriptName,
        [hashtable]$PenStyle = @{}
    )

    if ("Jint.Engine" -as [type]) {
        return $true
    }

    $scriptParent = if (-not [string]::IsNullOrWhiteSpace($InvocationScriptName)) {
        Split-Path -Path $InvocationScriptName -Parent -ErrorAction SilentlyContinue
    }
    else { $null }

    # Telusuri juga hingga folder root 'src' agar DLL di Runtime\ tetap ditemukan dari Private\Url
    $srcRoot = $BaseScriptRoot
    while ($srcRoot -and -not ((Test-Path (Join-Path $srcRoot "Support")) -and (Test-Path (Join-Path $srcRoot "Runtime")))) {
        $srcRoot = Split-Path -Parent $srcRoot
    }

    $basePaths = @(
        $BaseScriptRoot,
        $srcRoot,
        $scriptParent,
        (Get-Location).Path
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique

    $acornimaPath = $null
    $jintPath     = $null

    foreach ($base in $basePaths) {
        $foundJint = Get-ChildItem -Path $base -Filter "Jint.dll" -Recurse -Depth 3 -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($foundJint) {
            $candidateAcornima = Join-Path $foundJint.DirectoryName "Acornima.dll"
            if (Test-Path $candidateAcornima) {
                $jintPath     = $foundJint.FullName
                $acornimaPath = $candidateAcornima
                break
            }
        }
    }

    if ($acornimaPath -and $jintPath) {
        try {
            Add-Type -Path $acornimaPath -ErrorAction Stop
            Add-Type -Path $jintPath -ErrorAction Stop
            return $true
        }
        catch {
            Write-Host "[!] Gagal memuat Jint Engine: $($_.Exception.Message)" @PenStyle
            return $false
        }
    }

    Write-Host "[!] Jint.dll / Acornima.dll tidak ditemukan di sub-direktori proyek." @PenStyle
    return $false
}

function ConvertTo-JsEscapedString {
    [CmdletBinding()]
    param (
        [AllowNull()]
        [string]$Val
    )

    if ($null -eq $Val) { return "" }
    return ($Val -replace '\\', '\\' -replace "'", "\'" -replace "`r", '\r' -replace "`n", '\n')
}

function Reset-JintConstraints {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        $Engine
    )

    try { $Engine.ResetConstraints() }
    catch {
        try { $Engine.Constraints.Reset() } catch {}
    }
}

function New-JsPageSandbox {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [System.Uri]$BaseUri,

        [hashtable]$PenStyle = @{}
    )

    $captured = [System.Collections.Generic.Queue[string]]::new()
    $errors   = [System.Collections.Generic.List[string]]::new()

    $cts  = [System.Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(6))
    $opts = [Jint.Options]::new()

    # Pastikan CLR interop nonaktif (Jint 4.x & 3.x)
    if ($null -ne $opts.PSObject.Properties['Interop'] -and $null -ne $opts.Interop) {
        if ($null -ne $opts.Interop.PSObject.Properties['Enabled']) {
            $opts.Interop.Enabled = $false
        }
    }
    else {
        try { $opts = $opts.AllowClr($false) } catch {}
    }

    # Jint 4.x: Cari extension method publik pada static class di Jint.dll
    $jintAsm   = [Jint.Engine].Assembly
    $jintTypes = try { $jintAsm.GetTypes() } catch [System.Reflection.ReflectionTypeLoadException] { $_.Exception.Types | Where-Object { $null -ne $_ } }

    $invokeJintExt = {
        param([ref]$OptionsRef, [string]$MethodName, $ArgVal)
        foreach ($t in $jintTypes) {
            if (-not ($t.IsAbstract -and $t.IsSealed)) { continue }
            $m = $t.GetMethods([System.Reflection.BindingFlags]'Public,Static') |
                Where-Object {
                    $_.Name -eq $MethodName -and
                    $_.GetParameters().Count -eq 2 -and
                    $_.GetParameters()[0].ParameterType -eq [Jint.Options]
                } | Select-Object -First 1
            if ($m) {
                $pType    = $m.GetParameters()[1].ParameterType
                $typedArg = if ($pType.IsInstanceOfType($ArgVal)) { $ArgVal } else { [System.Convert]::ChangeType($ArgVal, $pType) }
                $res      = $m.Invoke($null, [object[]]@($OptionsRef.Value, $typedArg))
                if ($null -ne $res) { $OptionsRef.Value = $res }
                return $true
            }
        }
        return $false
    }

    $memLimited  = & $invokeJintExt ([ref]$opts) 'LimitMemory'       ([long](64 * 1024 * 1024))
    $stmtLimited = & $invokeJintExt ([ref]$opts) 'MaxStatements'     ([int]1000000)
    $ctsBound    = & $invokeJintExt ([ref]$opts) 'CancellationToken' ($cts.Token)
    [void](& $invokeJintExt ([ref]$opts) 'TimeoutInterval' ([TimeSpan]::FromSeconds(6)))
    [void](& $invokeJintExt ([ref]$opts) 'LimitRecursion'  ([int]64))
    [void](& $invokeJintExt ([ref]$opts) 'MaxArraySize'    ([int]100000))

    if (-not ($memLimited -and $stmtLimited -and $ctsBound)) {
        $cts.Dispose()
        Write-Host "[!] Peringatan Keamanan: Limit Jint gagal (Mem=$memLimited, Stmt=$stmtLimited, Cts=$ctsBound)." @PenStyle
        return $null
    }

    $engine = [Jint.Engine]::new($opts)

    # Suntikkan pure delegate Action[string] agar tidak bisa direfleksikan/di-Clear() oleh JS
    $captureDelegate = [System.Delegate]::CreateDelegate([System.Action[string]], $captured, "Enqueue")
    $engine.SetValue("__nativeCapture", $captureDelegate) | Out-Null

    $safeHref   = ConvertTo-JsEscapedString $BaseUri.AbsoluteUri
    $safeHost   = ConvertTo-JsEscapedString $BaseUri.Host
    $safeProto  = ConvertTo-JsEscapedString "$($BaseUri.Scheme):"
    $safeOrigin = ConvertTo-JsEscapedString "$($BaseUri.Scheme)://$($BaseUri.Authority)"
    $safePath   = ConvertTo-JsEscapedString $BaseUri.AbsolutePath
    $safeSearch = ConvertTo-JsEscapedString $BaseUri.Query

    $shim = @'
var window = this, self = this, globalThis = this;
window.top = window;
window.parent = window;
window.frames = [];
var _lifecycleCallbacks = [];

function __capture(v) {
    if (v !== null && v !== undefined) {
        var s = String(v).trim();
        if (s !== '') {
            __nativeCapture(s);
        }
    }
}

// Polyfill Base64 (atob / btoa) tahan whitespace/obfuscation
var _b64chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=';
function atob(input) {
    var str = String(input || '').replace(/[^A-Za-z0-9+/=]/g, '').replace(/=+$/, '');
    var output = '';
    for (var bc = 0, bs = 0, buffer, i = 0; buffer = str.charAt(i++); ~buffer && (bs = bc % 4 ? bs * 64 + buffer : buffer, bc++ % 4) ? output += String.fromCharCode(255 & bs >> (-2 * bc & 6)) : 0) {
        buffer = _b64chars.indexOf(buffer);
    }
    return output;
}
function btoa(input) {
    var str = String(input || '');
    var output = '';
    for (var block = 0, charCode, i = 0, map = _b64chars; str.charAt(i | 0) || (map = '=', i % 1); output += map.charAt(63 & block >> 8 - i % 1 * 8)) {
        charCode = str.charCodeAt(i += 3 / 4);
        block = block << 8 | charCode;
    }
    return output;
}

// Polyfill URL & URLSearchParams (WHATWG)
function URLSearchParams(init) {
    this._params = [];
    if (typeof init === 'string') {
        var q = init.replace(/^\?/, '');
        if (q) {
            var pairs = q.split('&');
            for (var i = 0; i < pairs.length; i++) {
                var idx = pairs[i].indexOf('=');
                if (idx >= 0) this._params.push([decodeURIComponent(pairs[i].slice(0, idx)), decodeURIComponent(pairs[i].slice(idx + 1))]);
                else this._params.push([decodeURIComponent(pairs[i]), '']);
            }
        }
    } else if (init && typeof init === 'object') {
        var keys = Object.keys(init);
        for (var j = 0; j < keys.length; j++) this._params.push([keys[j], String(init[keys[j]])]);
    }
}
URLSearchParams.prototype.append = function(k, v) { this._params.push([String(k), String(v)]); };
URLSearchParams.prototype.set = function(k, v) {
    this.delete(k);
    this._params.push([String(k), String(v)]);
};
URLSearchParams.prototype.delete = function(k) {
    this._params = this._params.filter(function(p) { return p[0] !== String(k); });
};
URLSearchParams.prototype.get = function(k) {
    for (var i = 0; i < this._params.length; i++) if (this._params[i][0] === String(k)) return this._params[i][1];
    return null;
};
URLSearchParams.prototype.has = function(k) { return this.get(k) !== null; };
URLSearchParams.prototype.toString = function() {
    return this._params.map(function(p) { return encodeURIComponent(p[0]) + '=' + encodeURIComponent(p[1]); }).join('&');
};

function URL(url, base) {
    var raw = String(url || '');
    if (base && !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(raw)) {
        var b = String(base);
        if (raw.indexOf('//') === 0) raw = (b.split('//')[0] || 'https:') + raw;
        else if (raw.charAt(0) === '/') raw = b.replace(/^(https?:\/\/[^\/]+).*$/, '$1') + raw;
        else raw = b.replace(/\/[^\/]*$/, '/') + raw;
    }
    var m = raw.match(/^(https?:|wss?:)\/\/([^\/?#]+)([^?#]*)(\?[^#]*)?(#.*)?$/i);
    this.protocol = m ? m[1].toLowerCase() : '__SAFE_PROTO__';
    this.host = m ? m[2] : '__SAFE_HOST__';
    this.hostname = this.host.split(':')[0];
    this.port = this.host.split(':')[1] || '';
    this.origin = this.protocol + '//' + this.host;
    this.pathname = m ? (m[3] || '/') : '/';
    this._search = m ? (m[4] || '') : '';
    this.hash = m ? (m[5] || '') : '';
    this.searchParams = new URLSearchParams(this._search);
}
Object.defineProperty(URL.prototype, 'search', {
    get: function() {
        var sp = this.searchParams.toString();
        return sp ? '?' + sp : this._search;
    },
    set: function(v) {
        this._search = v ? (v.charAt(0) === '?' ? v : '?' + v) : '';
        this.searchParams = new URLSearchParams(this._search);
    }
});
Object.defineProperty(URL.prototype, 'href', {
    get: function() { return this.origin + this.pathname + this.search + this.hash; },
    set: function(v) { var u = new URL(v); Object.assign(this, u); }
});
URL.prototype.toString = function() { return this.href; };

function _extractHtmlUrls(html) {
    var str = String(html || '');
    var attrRegex = /\b(?:src|href|data|action|poster)\s*=\s*["']([^"']+)["']/gi;
    var match;
    while ((match = attrRegex.exec(str)) !== null) {
        __capture(match[1]);
    }
    var metaRegex = /http-equiv\s*=\s*["']refresh["'][^>]*content\s*=\s*["'][^"']*url\s*=\s*([^"';\s]+)/gi;
    while ((match = metaRegex.exec(str)) !== null) {
        __capture(match[1]);
    }
    var cssRegex = /url\(\s*["']?([^"')]+)["']?\s*\)/gi;
    while ((match = cssRegex.exec(str)) !== null) {
        __capture(match[1]);
    }
}

var location = {
    _href: '__SAFE_HREF__',
    protocol: '__SAFE_PROTO__',
    host: '__SAFE_HOST__',
    hostname: '__SAFE_HOST__',
    origin: '__SAFE_ORIGIN__',
    pathname: '__SAFE_PATH__',
    search: '__SAFE_SEARCH__',
    hash: '',
    get href() { return this._href; },
    set href(v) { __capture(v); this._href = v; },
    replace: function(v) { __capture(v); },
    assign: function(v) { __capture(v); },
    toString: function() { return this._href; }
};
window.location = location;

function _makeStyle() {
    var _bg = '';
    return {
        cssText: '',
        get backgroundImage() { return _bg; },
        set backgroundImage(v) {
            _bg = String(v || '');
            var m = _bg.match(/url\(\s*["']?([^"')]+)["']?\s*\)/i);
            if (m && m[1]) __capture(m[1]);
        },
        set background(v) {
            var m = String(v || '').match(/url\(\s*["']?([^"')]+)["']?\s*\)/i);
            if (m && m[1]) __capture(m[1]);
        },
        setProperty: function(k, v) {
            if (/^background(-image)?$/i.test(k)) {
                var m = String(v || '').match(/url\(\s*["']?([^"')]+)["']?\s*\)/i);
                if (m && m[1]) __capture(m[1]);
            }
        },
        removeProperty: function() {},
        getPropertyValue: function() { return ''; }
    };
}

var _sharedParent = null;

function _mockEl(tag, depth) {
    var d = depth || 0;
    var canNest = d < 3;
    var el = {
        tagName: String(tag || 'div').toUpperCase(),
        nodeName: String(tag || 'div').toUpperCase(),
        nodeType: 1,
        id: '',
        className: '',
        name: '',
        type: '',
        value: '',
        checked: true,
        selected: true,
        disabled: false,
        onsubmit: null,
        onchange: null,
        onfocusin: null,
        attributes: {},
        style: _makeStyle(),
        dataset: {},
        offsetWidth: 800,
        offsetHeight: 600,
        clientWidth: 800,
        clientHeight: 600,
        classList: { add: function(){}, remove: function(){}, toggle: function(){}, contains: function(){ return false; } },
        get children() { return canNest ? [_mockEl('div', 3)] : []; },
        get childNodes() { return canNest ? [_mockEl('div', 3)] : []; },
        get elements() { return canNest ? [_mockEl('input', 3)] : []; },
        _innerHTML: '',
        _src: '',
        get ownerDocument() { return document; },
        get contentDocument() { return document; },
        get contentWindow() { return window; },
        get parentNode() { return _sharedParent || el; },
        get parentElement() { return _sharedParent || el; },
        get previousElementSibling() { return canNest ? _mockEl('div', d + 1) : null; },
        get nextElementSibling() { return canNest ? _mockEl('div', d + 1) : null; },
        get firstElementChild() { return canNest ? _mockEl('div', d + 1) : null; },
        get lastElementChild() { return canNest ? _mockEl('div', d + 1) : null; },
        get firstChild() { return canNest ? _mockEl('div', d + 1) : null; },
        get lastChild() { return canNest ? _mockEl('div', d + 1) : null; },
        get src() { return this._src; },
        set src(v) { this._src = v; __capture(v); },
        set href(v) { __capture(v); },
        set data(v) { __capture(v); },
        set action(v) { __capture(v); },
        get innerHTML() { return this._innerHTML; },
        set innerHTML(v) { this._innerHTML = v; _extractHtmlUrls(v); },
        get textContent() { return this._innerHTML; },
        set textContent(v) { this._innerHTML = v; },
        get text() { return this._innerHTML; },
        set text(v) { this._innerHTML = v; },
        set outerHTML(v) { _extractHtmlUrls(v); },
        insertAdjacentHTML: function(pos, v) { _extractHtmlUrls(v); },
        setAttribute: function(k, v) {
            this.attributes[k] = { value: v, expando: false };
            if (/^(src|href|data|action|poster)$/i.test(k)) __capture(v);
        },
        getAttribute: function(k) {
            if (k === 'src') return this._src;
            return '';
        },
        hasAttribute: function(k) { return k === 'src' && !!this._src; },
        removeAttribute: function() {},
        appendChild: function(c) { if (c && c._src) __capture(c._src); return c || _mockEl('div', d + 1); },
        insertBefore: function(c) { if (c && c._src) __capture(c._src); return c || _mockEl('div', d + 1); },
        removeChild: function(c) { return c; },
        replaceChild: function(c) { return c; },
        remove: function() {},
        cloneNode: function() { return _mockEl(this.tagName, d); },
        closest: function() { return canNest ? _mockEl('div', d + 1) : null; },
        matches: function() { return false; },
        contains: function() { return false; },
        focus: function() {},
        blur: function() {},
        click: function() {},
        submit: function() {},
        dispatchEvent: function() { return true; },
        getBoundingClientRect: function() { return { width: 800, height: 600, top: 0, left: 0, right: 800, bottom: 600 }; },
        querySelector: function() { return canNest ? _mockEl('div', d + 1) : null; },
        querySelectorAll: function() { return []; },
        getElementsByClassName: function() { return [_mockEl('div', d + 1)]; },
        getElementsByTagName: function(t) {
            if (String(t).toLowerCase() === 'script') return [currentScriptObj];
            return canNest ? [_mockEl(t, 3), _mockEl(t, 3)] : [];
        },
        addEventListener: function(ev, fn) {
            if (typeof fn === 'function' && /^(load|DOMContentLoaded)$/i.test(ev)) {
                _lifecycleCallbacks.push(fn);
            }
        },
        removeEventListener: function() {}
    };
    return el;
}

_sharedParent = _mockEl('div', 3);
var currentScriptObj = _mockEl('script', 0);

function __setCurrentScript(src, inner) {
    currentScriptObj._src = src || '';
    currentScriptObj._innerHTML = inner || '';
}

var document = {
    nodeType: 9,
    location: location,
    defaultView: window,
    URL: '__SAFE_HREF__',
    documentURI: '__SAFE_HREF__',
    domain: '__SAFE_HOST__',
    cookie: '',
    referrer: '',
    readyState: 'complete',
    currentScript: currentScriptObj,
    scripts: [currentScriptObj],
    implementation: {
        createHTMLDocument: function() { return document; },
        createDocument: function() { return document; },
        hasFeature: function() { return true; }
    },
    createRange: function() {
        return {
            selectNodeContents: function() {},
            createContextualFragment: function(html) {
                _extractHtmlUrls(html);
                return _mockEl('fragment', true);
            }
        };
    },
    createElement: function(t) { return _mockEl(t, false); },
    createElementNS: function(ns, t) { return _mockEl(t, false); },
    createDocumentFragment: function() { return _mockEl('fragment', false); },
    createTextNode: function() { return { nodeType: 3 }; },
    getElementById: function() { return _mockEl('div', false); },
    querySelector: function() { return _mockEl('div', false); },
    querySelectorAll: function() { return []; },
    getElementsByTagName: function(t) {
        if (String(t).toLowerCase() === 'script') return [currentScriptObj];
        return [_mockEl(t, 3), _mockEl(t, 3)];
    },
    getElementsByClassName: function() { return [_mockEl('div', false)]; },
    write: function(html) {
        _extractHtmlUrls(html);
        var m = String(html).match(/(https?:|wss?:)?\/\/[^\s"'<>]+/gi);
        if (m) m.forEach(function(u) { __capture(u); });
    },
    writeln: function(html) { this.write(html); },
    addEventListener: function(ev, fn) {
        if (typeof fn === 'function' && /^(DOMContentLoaded|load|readystatechange)$/i.test(ev)) {
            _lifecycleCallbacks.push(fn);
        }
    },
    removeEventListener: function() {},
    head: _mockEl('head', false),
    body: _mockEl('body', false),
    documentElement: _mockEl('html', false)
};

window.document = document;
self.document = document;
globalThis.document = document;

// Honey-pot jQuery ($) stub untuk tema Blogger/CMS
function _jqObj() {
    return {
        length: 1,
        0: _mockEl('div', 0),
        ready: function(fn) { if (typeof fn === 'function') _lifecycleCallbacks.push(fn); return this; },
        load: function(fn) { if (typeof fn === 'function') _lifecycleCallbacks.push(fn); return this; },
        bind: function(ev, fn) { if (typeof fn === 'function' && /^(load|ready)$/i.test(ev)) _lifecycleCallbacks.push(fn); return this; },
        on: function(ev, sel, fn) {
            var cb = typeof sel === 'function' ? sel : fn;
            if (typeof cb === 'function' && /^(load|ready)$/i.test(ev)) _lifecycleCallbacks.push(cb);
            return this;
        },
        off: function() { return this; },
        unbind: function() { return this; },
        trigger: function() { return this; },
        resize: function() { return this; },
        scroll: function() { return this; },
        click: function() { return this; },
        change: function() { return this; },
        submit: function() { return this; },
        focus: function() { return this; },
        blur: function() { return this; },
        hover: function() { return this; },
        each: function() { return this; },
        find: function() { return _jqObj(); },
        children: function() { return _jqObj(); },
        parent: function() { return _jqObj(); },
        closest: function() { return _jqObj(); },
        filter: function() { return _jqObj(); },
        not: function() { return _jqObj(); },
        eq: function() { return _jqObj(); },
        first: function() { return _jqObj(); },
        last: function() { return _jqObj(); },
        is: function() { return false; },
        attr: function(k, v) { if (v !== undefined && /^(src|href|data|action)$/i.test(k)) __capture(v); return v !== undefined ? this : ''; },
        prop: function(k, v) { return v !== undefined ? this : false; },
        removeAttr: function() { return this; },
        data: function() { return ''; },
        val: function(v) { return v !== undefined ? this : ''; },
        html: function(v) { if (v !== undefined) _extractHtmlUrls(v); return v !== undefined ? this : ''; },
        text: function(v) { return v !== undefined ? this : ''; },
        append: function(v) { _extractHtmlUrls(v); return this; },
        prepend: function(v) { _extractHtmlUrls(v); return this; },
        empty: function() { return this; },
        remove: function() { return this; },
        addClass: function() { return this; },
        removeClass: function() { return this; },
        toggleClass: function() { return this; },
        hasClass: function() { return false; },
        css: function() { return this; },
        show: function() { return this; },
        hide: function() { return this; },
        toggle: function() { return this; },
        width: function() { return 800; },
        height: function() { return 600; },
        scrollTop: function() { return 0; },
        scrollLeft: function() { return 0; }
    };
}

var jQuery = function(arg) {
    if (typeof arg === 'function') { _lifecycleCallbacks.push(arg); }
    return _jqObj();
};
jQuery.ajax = function(urlOrOpts, opts) {
    var cfg = typeof urlOrOpts === 'string' ? (opts || {}) : (urlOrOpts || {});
    var u = typeof urlOrOpts === 'string' ? urlOrOpts : cfg.url;
    if (u) __capture(u);
    return { done: function() { return this; }, fail: function() { return this; }, always: function() { return this; } };
};
jQuery.get = function(u) { if (u) __capture(u); return jQuery.ajax(u); };
jQuery.getJSON = function(u) { if (u) __capture(u); return jQuery.ajax(u); };
jQuery.post = function(u) { if (u) __capture(u); return jQuery.ajax(u); };
jQuery.extend = Object.assign;
jQuery.fn = {};
var $ = jQuery;

var navigator = {
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    language: 'en-US',
    languages: ['en-US', 'en', 'id'],
    platform: 'Win32',
    cookieEnabled: false,
    sendBeacon: function(u) { __capture(u); return true; }
};

var screen = { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24 };
var history = {
    pushState: function(s, t, u) { if (u) __capture(u); },
    replaceState: function(s, t, u) { if (u) __capture(u); }
};
var performance = { now: function() { return Date.now(); }, timing: {} };
var _storage = { getItem: function(){ return null; }, setItem: function(){}, removeItem: function(){}, clear: function(){} };
var localStorage = _storage, sessionStorage = _storage;

function Event(type, opts) { this.type = type; this.bubbles = !!(opts && opts.bubbles); }
function CustomEvent(type, opts) { this.type = type; this.detail = opts ? opts.detail : null; }

window.addEventListener = document.addEventListener;
window.removeEventListener = function() {};
window.postMessage = function() {};
window.matchMedia = function() { return { matches: false, addListener: function(){}, addEventListener: function(){} }; };
window.getComputedStyle = function() { return { getPropertyValue: function(){ return ''; } }; };
window.open = function(u) { __capture(u); return window; };
window.requestAnimationFrame = function(fn) { if (typeof fn === 'function') { try { fn(Date.now()); } catch(e) {} } };
window.cancelAnimationFrame = function() {};

function MutationObserver() { this.observe = function(){}; this.disconnect = function(){}; }
function IntersectionObserver() { this.observe = function(){}; this.disconnect = function(){}; }
function ResizeObserver() { this.observe = function(){}; this.disconnect = function(){}; }

function fetch(input) {
    __capture(typeof input === 'string' ? input : (input && input.url));
    var emptyResp = {
        ok: true,
        status: 200,
        statusText: 'OK',
        headers: { get: function() { return null; } },
        text: function() { return Promise.resolve(''); },
        json: function() { return Promise.resolve({}); },
        blob: function() { return Promise.resolve({}); },
        arrayBuffer: function() { return Promise.resolve(new ArrayBuffer(0)); }
    };
    if (typeof Promise !== 'undefined') {
        return Promise.resolve(emptyResp);
    }
    return { then: function(cb) { if (cb) cb(emptyResp); return this; }, catch: function() { return this; } };
}

function XMLHttpRequest() {}
XMLHttpRequest.prototype.open = function(m, u) { __capture(u); };
XMLHttpRequest.prototype.send = function() {};
XMLHttpRequest.prototype.setRequestHeader = function() {};

function WebSocket(u) { __capture(u); }
function Image() { return _mockEl('img', false); }
function setTimeout(fn) { if (typeof fn === 'function') { try { fn(); } catch(e) {} } }
function setInterval() {}
function clearTimeout() {}
function clearInterval() {}

function __triggerLifecycle() {
    if (typeof window.onload === 'function') { try { window.onload(); } catch(e) {} }
    if (typeof document.onload === 'function') { try { document.onload(); } catch(e) {} }
    if (typeof document.onreadystatechange === 'function') { try { document.onreadystatechange(); } catch(e) {} }
    for (var i = 0; i < _lifecycleCallbacks.length; i++) {
        try { _lifecycleCallbacks[i]({ type: 'DOMContentLoaded', target: document }); } catch(e) {}
    }
}
'@

    $shim = $shim.Replace('__SAFE_HREF__', $safeHref)
    $shim = $shim.Replace('__SAFE_HOST__', $safeHost)
    $shim = $shim.Replace('__SAFE_PROTO__', $safeProto)
    $shim = $shim.Replace('__SAFE_ORIGIN__', $safeOrigin)
    $shim = $shim.Replace('__SAFE_PATH__', $safePath)
    $shim = $shim.Replace('__SAFE_SEARCH__', $safeSearch)

    try {
        $engine.Execute($shim) | Out-Null
    }
    catch {
        $errors.Add("Shim error: $($_.Exception.Message)")
        $cts.Dispose()
        return $null
    }

    return [PSCustomObject]@{
        Engine   = $engine
        Captured = $captured
        Errors   = $errors
        Cts      = $cts
    }
}