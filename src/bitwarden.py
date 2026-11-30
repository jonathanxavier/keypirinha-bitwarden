# Keypirinha launcher (keypirinha.com)

import keypirinha as kp
import keypirinha_util as kpu
import keypirinha_net as kpnet
import json
import traceback
import urllib.error
import urllib.parse
import urllib.request
import http.client
import os
import shutil
import subprocess
import threading
import time


class bitwarden(kp.Plugin):
    API_URL = "http://localhost:8087"

    ACTION_COPY_USER = "copy_user"
    ACTION_COPY_PASSWORD = "copy_password"
    ACTION_COPY_TOPT = "copy_topt"
    ACTION_OPEN_URL = "open_url"
    ACTION_UNLOCK = "unlock"
    ACTION_START_SERVER = "start_server"

    ITEMCAT_RESULT = kp.ItemCategory.USER_BASE + 2
    ITEMCAT_LOCK = kp.ItemCategory.USER_BASE + 3
    ITEMCAT_UNLOCK = kp.ItemCategory.USER_BASE + 4
    ITEMCAT_START_SERVER = kp.ItemCategory.USER_BASE + 5
    ITEMCAT_STATUS = kp.ItemCategory.USER_BASE + 6
    ITEMCAT_STOP_SERVER = kp.ItemCategory.USER_BASE + 7
    ITEMCAT_GENERATE = kp.ItemCategory.USER_BASE + 8
    ITEMCAT_GENERATE_RESULT = kp.ItemCategory.USER_BASE + 9
    ITEMCAT_SEARCH = kp.ItemCategory.USER_BASE + 10
    ITEMCAT_UNLOCK_THEN_SEARCH = kp.ItemCategory.USER_BASE + 11
    ITEMCAT_PROMPT = kp.ItemCategory.USER_BASE + 12
    CREDENTIAL_RETRIVAL = "dynamic"

    # Configuration settings
    BW_EXECUTABLE_PATH = "bw"
    AUTO_START_SERVER = True
    UNLOCK_METHOD = "prompt"
    UNLOCK_PASSWORD_FILE = ""
    UNLOCK_PASSWORD_ENV = "BW_MASTER_PASS"
    _server_process = None
    _generator_presets = []
    _cached_results = []

    """
    One-line description of your plugin.

    This block is a longer and more detailed description of your plugin that may
    span on several lines, albeit not being required by the application.

    You may have several plugins defined in this module. It can be useful to
    logically separate the features of your package. All your plugin classes
    will be instantiated by Keypirinha as long as they are derived directly or
    indirectly from :py:class:`keypirinha.Plugin` (aliased ``kp.Plugin`` here).

    In case you want to have a base class for your plugins, you must prefix its
    name with an underscore (``_``) to indicate Keypirinha it is not meant to be
    instantiated directly.

    In rare cases, you may need an even more powerful way of telling Keypirinha
    what classes to instantiate: the ``__keypirinha_plugins__`` global variable
    may be declared in this module. It can be either an iterable of class
    objects derived from :py:class:`keypirinha.Plugin`; or, even more dynamic,
    it can be a callable that returns an iterable of class objects. Check out
    the ``StressTest`` example from the SDK for an example.

    Up to 100 plugins are supported per module.

    More detailed documentation at: http://keypirinha.com/api/plugin.html
    """
    def __init__(self):
        super().__init__()
        self._settings = None
        self._cached_results = []
        self._server_lock = threading.Lock()
        self._known_state = "unknown"
        self._last_server_error = ""
        self._attempted_unlock_chain_len = 0
        self._last_unlock_failed = False
        self._last_unlock_error = ""

    def on_start(self):
        self._read_config()

        # Auto-start server (and auto-unlock if configured)
        if self.AUTO_START_SERVER:
            self._ensure_server_running(refresh_catalog=False)

        # register actions
        actions = [
            self.create_action(
                name=self.ACTION_COPY_USER,
                label="Copy Username",
                short_desc="Copy username to clipboard"),
            self.create_action(
                name=self.ACTION_COPY_PASSWORD,
                label="Copy Password",
                short_desc="Copy password to clipboard"),
            self.create_action(
                name=self.ACTION_COPY_TOPT,
                label="Copy One Time Token",
                short_desc="Copy One Time Token to clipboard"),
            self.create_action(
                name=self.ACTION_OPEN_URL,
                label="Open URL",
                short_desc="Open the URL in clipboard")]
        self.set_actions(self.ITEMCAT_RESULT, actions)

    def on_events(self, flags):
        if flags & kp.Events.PACKCONFIG:
            self._read_config()
            self.on_catalog()

    def _read_config(self):
        settings = self.load_settings()
        self._settings = settings
        self.CREDENTIAL_RETRIVAL = settings.get_stripped(
            "credential_retrival",
            section="bitwarden",
            fallback="dynamic").lower()
        self.API_URL = settings.get_stripped(
            "bitwarden_api",
            section="bitwarden",
            fallback="http://localhost:8087")
        self.BW_EXECUTABLE_PATH = settings.get_stripped(
            "bw_executable_path",
            section="bitwarden",
            fallback="bw")
        self.AUTO_START_SERVER = settings.get_bool(
            "auto_start_server",
            section="bitwarden",
            fallback=True)
        self.UNLOCK_METHOD = settings.get_stripped(
            "unlock_method",
            section="bitwarden",
            fallback="none")
        self.UNLOCK_PASSWORD_FILE = settings.get_stripped(
            "unlock_password_file",
            section="bitwarden",
            fallback="")
        self.UNLOCK_PASSWORD_ENV = settings.get_stripped(
            "unlock_password_env",
            section="bitwarden",
            fallback="BW_MASTER_PASS")

        # Load generator presets from INI
        self._load_generator_presets(settings)

    def _load_generator_presets(self, settings=None):
        """Parse [generator.*] sections from settings. Reloads presets if settings changed."""
        if settings is None:
            settings = self._settings if self._settings is not None else self.load_settings()
            self._settings = settings
        self._generator_presets = []
        found_sections = []
        for section in settings.sections():
            if section.lower().startswith("generator."):
                found_sections.append(section)
                label = section[len("generator."):]
                preset_type = settings.get_stripped("type", section=section, fallback="password").lower()
                if preset_type == "passphrase":
                    preset = {
                        "label": label,
                        "type": "passphrase",
                        "words": settings.get_int("words", section=section, fallback=3),
                        "separator": settings.get_stripped("separator", section=section, fallback="-"),
                        "capitalize": settings.get_bool("capitalize", section=section, fallback=False),
                        "include_number": settings.get_bool("include_number", section=section, fallback=False),
                    }
                else:
                    preset = {
                        "label": label,
                        "type": "password",
                        "length": settings.get_int("length", section=section, fallback=16),
                        "uppercase": settings.get_bool("uppercase", section=section, fallback=True),
                        "lowercase": settings.get_bool("lowercase", section=section, fallback=True),
                        "numbers": settings.get_bool("numbers", section=section, fallback=True),
                        "special": settings.get_bool("special", section=section, fallback=False),
                    }
                self._generator_presets.append(preset)
        self.info(f"Loaded {len(self._generator_presets)} generator presets from sections: {found_sections}")

    def _create_credential_item(self, result):
        if not isinstance(result, dict) or result.get("type") != 1:
            return None
        login = result.get("login") or {}
        label = result.get("name") or "(Unnamed)"
        item_id = str(result.get("id") or label)
        return self.create_item(
            category=self.ITEMCAT_RESULT,
            label=label,
            short_desc=str(login.get("username") or "-"),
            target=item_id,
            args_hint=kp.ItemArgsHint.FORBIDDEN,
            hit_hint=kp.ItemHitHint.NOARGS,
            data_bag=json.dumps(result))

    @staticmethod
    def _matches_query(result, query_lower):
        if not isinstance(result, dict):
            return False
        name = (result.get("name") or "").lower()
        if query_lower in name:
            return True
        login = result.get("login") or {}
        username = (login.get("username") or "").lower()
        if query_lower in username:
            return True
        for uri_entry in (login.get("uris") or []):
            if isinstance(uri_entry, dict) and query_lower in (uri_entry.get("uri") or "").lower():
                return True
        return False

    def _load_cached_results(self):
        """Fetch and cache login items in memory for static retrieval mode."""
        if self.should_terminate():
            return
        try:
            opener = kpnet.build_urllib_opener()
            with opener.open(self.API_URL + "/list/object/items", timeout=30) as conn:
                response = conn.read()
            results = self._parse_api_response(response)
            if isinstance(results, list):
                self._cached_results = [
                    r for r in results
                    if isinstance(r, dict) and r.get("type") == 1
                ]
            else:
                self._cached_results = []
        except Exception as exc:
            self._cached_results = []
            self.warn(f"Failed to cache Bitwarden items: {exc}")

    def on_catalog(self):
        # Reload presets in case INI was edited since plugin load
        self._load_generator_presets()
        catalog = []

        # Single status check for both server availability and vault state
        state = self._get_state()
        server_running = state != "stopped"
        vault_locked = state == "locked"

        if self.CREDENTIAL_RETRIVAL == "static" and state == "unlocked":
            self._load_cached_results()
        else:
            self._cached_results = []

        status_desc = self._format_status_desc(state)

        # Add scoped Search command (always visible; auto-starts server and prompts to unlock if needed)
        catalog.append(self.create_item(
            category=self.ITEMCAT_SEARCH,
            label="Bitwarden: Search",
            short_desc="Search credentials in Bitwarden vault (auto-starts & unlocks if needed)",
            target="search",
            args_hint=kp.ItemArgsHint.REQUIRED,
            hit_hint=kp.ItemHitHint.NOARGS))

        # Add Status command (always visible) with current live status
        catalog.append(self.create_item(
            category=self.ITEMCAT_STATUS,
            label="Bitwarden Status",
            short_desc=status_desc,
            target="status",
            args_hint=kp.ItemArgsHint.ACCEPTED,
            hit_hint=kp.ItemHitHint.NOARGS))

        catalog.append(self.create_item(
            category=self.ITEMCAT_LOCK,
            label="Lock Bitwarden",
            short_desc="Lock Bitwarden so that nobody can use it without a password",
            target="lock",
            args_hint=kp.ItemArgsHint.FORBIDDEN,
            hit_hint=kp.ItemHitHint.NOARGS))

        # Add Start/Stop Server commands depending on current state
        if not server_running:
            catalog.append(self.create_item(
                category=self.ITEMCAT_START_SERVER,
                label="Start Bitwarden Server",
                short_desc="Start bw serve API server",
                target="start_server",
                args_hint=kp.ItemArgsHint.FORBIDDEN,
                hit_hint=kp.ItemHitHint.NOARGS))
        else:
            catalog.append(self.create_item(
                category=self.ITEMCAT_STOP_SERVER,
                label="Stop Bitwarden Server",
                short_desc="Stop bw serve API server",
                target="stop_server",
                args_hint=kp.ItemArgsHint.FORBIDDEN,
                hit_hint=kp.ItemHitHint.NOARGS))

        # Add Unlock command if server is stopped or vault is locked
        if (not server_running or vault_locked) and state != "unauthenticated":
            catalog.append(self.create_item(
                category=self.ITEMCAT_UNLOCK,
                label="Unlock Bitwarden",
                short_desc="Enter master password to start server (if needed) and unlock vault",
                target="unlock",
                args_hint=kp.ItemArgsHint.ACCEPTED,
                hit_hint=kp.ItemHitHint.NOARGS))

        # Add Generate Password command (always visible)
        if self._generator_presets:
            catalog.append(self.create_item(
                category=self.ITEMCAT_GENERATE,
                label="Generate Password",
                short_desc="Press Tab to choose from a list of presets",
                target="generate",
                args_hint=kp.ItemArgsHint.ACCEPTED,
                hit_hint=kp.ItemHitHint.NOARGS))

        self.set_catalog(catalog)

    def on_suggest(self, user_input, items_chain):
        if not items_chain:
            self._attempted_unlock_chain_len = 0
            self._last_unlock_failed = False
            return

        if len(items_chain) == 1:
            self._attempted_unlock_chain_len = 0
            self._last_unlock_failed = False

        # Handle scoped Bitwarden search command (including inline server start & vault unlock)
        if items_chain[0].category() == self.ITEMCAT_SEARCH:
            self._handle_scoped_search_suggest(user_input, items_chain)
            return

        # Handle standalone unlock command with password input
        if len(items_chain) == 1 and items_chain[0].category() == self.ITEMCAT_UNLOCK:
            if user_input:
                suggestions = [self.create_item(
                    category=self.ITEMCAT_UNLOCK,
                    label="Unlock Vault",
                    short_desc="Press Enter to start server (if needed) and unlock with provided password",
                    target="unlock_submit",
                    args_hint=kp.ItemArgsHint.FORBIDDEN,
                    hit_hint=kp.ItemHitHint.IGNORE,
                    data_bag=user_input)]
                self.set_suggestions(suggestions, kp.Match.ANY, kp.Sort.NONE)
            return

        # Handle generate command - show preset sub-items
        if items_chain[0].category() == self.ITEMCAT_GENERATE:
            self._load_generator_presets()
            suggestions = []
            for preset in self._generator_presets:
                if preset["type"] == "passphrase":
                    summary = f"Passphrase · {preset['words']} words · sep '{preset['separator']}'"
                    if preset["capitalize"]:
                        summary += " · capitalized"
                    if preset["include_number"]:
                        summary += " · with number"
                else:
                    parts = [f"{preset['length']} chars"]
                    if preset["uppercase"]:
                        parts.append("upper")
                    if preset["lowercase"]:
                        parts.append("lower")
                    if preset["numbers"]:
                        parts.append("numbers")
                    if preset["special"]:
                        parts.append("special")
                    summary = " · ".join(parts)
                suggestions.append(self.create_item(
                    category=self.ITEMCAT_GENERATE_RESULT,
                    label=preset["label"],
                    short_desc=summary,
                    target=json.dumps(preset),
                    args_hint=kp.ItemArgsHint.FORBIDDEN,
                    hit_hint=kp.ItemHitHint.NOARGS))
            self.set_suggestions(suggestions, kp.Match.ANY, kp.Sort.NONE)
            return

        # Handle status item - show current real-time status when Tabbed into
        if items_chain[0].category() == self.ITEMCAT_STATUS:
            state = self._get_state()
            status_desc = self._format_status_desc(state, interactive=True)
            suggestions = [self.create_item(
                category=self.ITEMCAT_STATUS,
                label="Bitwarden Status",
                short_desc=status_desc,
                target="status",
                args_hint=kp.ItemArgsHint.ACCEPTED,
                hit_hint=kp.ItemHitHint.NOARGS)]
            self.set_suggestions(suggestions, kp.Match.ANY, kp.Sort.NONE)
            return

    def _handle_scoped_search_suggest(self, user_input, items_chain):
        current_item = items_chain[-1]

        # Step 1: If the user just submitted a master password via Unlock Vault item, unlock now
        if (current_item.category() == self.ITEMCAT_UNLOCK_THEN_SEARCH
                and self._attempted_unlock_chain_len < len(items_chain)):
            self._attempted_unlock_chain_len = len(items_chain)
            state = self._ensure_server_running(refresh_catalog=False)
            if state in ("stopped", "unauthenticated"):
                self._suggest_unavailable_error(state)
                return

            password = current_item.data_bag()
            if state == "locked" and password:
                ok, err_msg = self._unlock_vault(password, refresh_catalog=False, sync_async=True)
                if ok:
                    state = "unlocked"
                    self._last_unlock_failed = False
                    self._last_unlock_error = ""
                else:
                    state = "locked"
                    self._last_unlock_failed = True
                    self._last_unlock_error = err_msg or "Incorrect master password"
        else:
            # Step 2: Determine server & vault state without extra HTTP calls on every keystroke
            if not user_input:
                state = self._ensure_server_running(refresh_catalog=False)
            elif self._known_state == "locked":
                state = "locked"
            elif self._known_state == "unlocked":
                state = "unlocked"
            else:
                state = self._ensure_server_running(refresh_catalog=False)

        if state in ("stopped", "unauthenticated"):
            self._suggest_unavailable_error(state)
            return

        # Step 3: Vault is locked -> auto-unlock if configured, otherwise ask for Master Password inline
        if state == "locked":
            if (not user_input
                    and not self._last_unlock_failed
                    and self.UNLOCK_METHOD in ("password_file", "password_env")):
                if self._auto_unlock(refresh_catalog=False, sync_async=True):
                    state = "unlocked"

        if state == "locked":
            self._suggest_inline_unlock(user_input)
            return

        # Step 4: Vault is unlocked -> wait for search query (or show ready prompt right after unlock)
        self._last_unlock_failed = False
        query = user_input.strip()
        if not query:
            if current_item.category() == self.ITEMCAT_UNLOCK_THEN_SEARCH:
                self.set_suggestions([self.create_item(
                    category=self.ITEMCAT_PROMPT,
                    label="Vault unlocked — type to search",
                    short_desc="Start typing to search your Bitwarden credentials",
                    target="prompt_unlocked_ready",
                    args_hint=kp.ItemArgsHint.REQUIRED,
                    hit_hint=kp.ItemHitHint.IGNORE,
                    loop_on_suggest=True)],
                    kp.Match.ANY, kp.Sort.NONE)
            return

        self._suggest_search(query)

    def _suggest_unavailable_error(self, state):
        err_lower = (self._last_server_error or "").lower()
        if state == "unauthenticated" or "not logged in" in err_lower or "unauthenticated" in err_lower:
            self.set_suggestions([self.create_error_item(
                label="Bitwarden CLI is not logged in",
                short_desc="Run 'bw login' in a terminal once, then try again")],
                kp.Match.ANY, kp.Sort.NONE)
        else:
            self.set_suggestions([self.create_error_item(
                label="Failed to start Bitwarden server",
                short_desc=self._last_server_error or "Check bw_executable_path in bitwarden.ini")],
                kp.Match.ANY, kp.Sort.NONE)

    def _suggest_inline_unlock(self, user_input):
        if not user_input:
            if self._last_unlock_failed:
                self.set_suggestions([self.create_error_item(
                    label="Incorrect master password — try again",
                    short_desc=self._last_unlock_error or "Type your master password and press Enter")],
                    kp.Match.ANY, kp.Sort.NONE)
            else:
                self.set_suggestions([self.create_item(
                    category=self.ITEMCAT_PROMPT,
                    label="Vault is locked — enter Master Password",
                    short_desc="Type your master password and press Enter to unlock and search",
                    target="prompt_master_password",
                    args_hint=kp.ItemArgsHint.REQUIRED,
                    hit_hint=kp.ItemHitHint.IGNORE,
                    loop_on_suggest=True)],
                    kp.Match.ANY, kp.Sort.NONE)
            return

        self.set_suggestions([self.create_item(
            category=self.ITEMCAT_UNLOCK_THEN_SEARCH,
            label="Unlock Bitwarden Vault",
            short_desc="Press Enter to submit Master Password and continue to search",
            target="unlock_then_search",
            args_hint=kp.ItemArgsHint.REQUIRED,
            hit_hint=kp.ItemHitHint.IGNORE,
            loop_on_suggest=True,
            data_bag=user_input)],
            kp.Match.ANY, kp.Sort.NONE)

    def _suggest_search(self, query):
        if self.CREDENTIAL_RETRIVAL == "static":
            if not self._cached_results:
                state = self._ensure_server_running(refresh_catalog=False)
                if state in ("stopped", "unauthenticated"):
                    self._suggest_unavailable_error(state)
                    return
                if state == "locked":
                    self._suggest_inline_unlock(query)
                    return
                self._load_cached_results()

            suggestions = []
            for result in self._cached_results:
                item = self._create_credential_item(result)
                if item is not None:
                    suggestions.append(item)
            self.set_suggestions(suggestions, kp.Match.FUZZY, kp.Sort.SCORE_DESC)
            return

        # Dynamic mode: debounce keystrokes before querying the local API
        if self.should_terminate(0.250):
            return

        results = self._query_items_with_recovery(query)
        if results is None:
            return

        # Bitwarden CLI ignores 1-character search terms and returns all items;
        # filter locally when query is shorter than 2 characters.
        query_lower = query.lower()
        filter_locally = len(query) < 2

        suggestions = []
        for result in results:
            if filter_locally and not self._matches_query(result, query_lower):
                continue
            item = self._create_credential_item(result)
            if item is not None:
                suggestions.append(item)

        self.set_suggestions(suggestions, kp.Match.ANY, kp.Sort.NONE)

    def _query_items_with_recovery(self, query):
        """Query /list/object/items?search=...; auto-restart or switch to unlock prompt on failure."""
        sanitized_input = urllib.parse.quote(query)
        url = self.API_URL + "/list/object/items?search=" + sanitized_input

        for attempt in range(2):
            try:
                opener = kpnet.build_urllib_opener()
                with opener.open(url, timeout=10) as conn:
                    response = conn.read()
                if self.should_terminate():
                    return None
                self._known_state = "unlocked"
                results = self._parse_api_response(response)
                return results if isinstance(results, list) else []
            except urllib.error.HTTPError as exc:
                state = self._get_state()
                if state == "locked" or exc.code in (400, 401, 403):
                    if state == "unauthenticated":
                        self._suggest_unavailable_error(state)
                        return None
                    self._known_state = "locked"
                    self._suggest_inline_unlock(query)
                    return None
                self.set_suggestions([self.create_error_item(
                    label=query, short_desc=str(exc))],
                    kp.Match.ANY, kp.Sort.NONE)
                return None
            except Exception as exc:
                if attempt == 0:
                    state = self._ensure_server_running(refresh_catalog=False)
                    if state == "unlocked":
                        continue
                    if state == "locked":
                        self._suggest_inline_unlock(query)
                        return None
                    self._suggest_unavailable_error(state)
                    return None
                self.set_suggestions([self.create_error_item(
                    label=query, short_desc=f"Error: {exc}")],
                    kp.Match.ANY, kp.Sort.NONE)
                return None
        return None

    def on_execute(self, item, action):
        if item.category() in (self.ITEMCAT_SEARCH, self.ITEMCAT_PROMPT):
            return

        if item.category() == self.ITEMCAT_UNLOCK_THEN_SEARCH:
            password = item.data_bag()
            if password:
                self._ensure_server_running(refresh_catalog=False)
                self._unlock_vault(password)
            return

        # lock / unlock
        if item.category() == self.ITEMCAT_LOCK:
            try:
                parsed = urllib.parse.urlparse(self.API_URL)
                conn = http.client.HTTPConnection(parsed.hostname, parsed.port or 80, timeout=5)
                conn.request("POST", "/lock", "", {})
                res = conn.getresponse()
                res.read()
                self._known_state = "locked"
                self._cached_results = []
                self.info("Vault locked successfully")
            except Exception as exc:
                self.err(f"Failed to lock vault: {exc}")
            self.on_catalog()
            return

        # Start Server command
        if item.category() == self.ITEMCAT_START_SERVER:
            self._start_server(refresh_catalog=True)
            return

        # Stop Server command
        if item.category() == self.ITEMCAT_STOP_SERVER:
            self._stop_server()
            return

        # Standalone Unlock command with password
        if item.category() == self.ITEMCAT_UNLOCK:
            password = item.data_bag() or (item.target() if item.target() != "unlock" else "")
            if password:
                state = self._ensure_server_running(refresh_catalog=False)
                if state not in ("stopped", "unauthenticated"):
                    self._unlock_vault(password, refresh_catalog=True, sync_async=False)
            return

        # Generate password command (from a preset sub-item)
        if item.category() == self.ITEMCAT_GENERATE_RESULT:
            preset = json.loads(item.target())
            generated = self._generate_password(preset)
            if generated:
                kpu.set_clipboard(generated)
                self.info(f"Generated password copied to clipboard ({item.label()})")
            return

        # Generate password command (press Enter on parent item -> use default/first preset)
        if item.category() == self.ITEMCAT_GENERATE:
            self._load_generator_presets()
            if not self._generator_presets:
                self.warn("No generator presets configured")
                return
            preset = None
            for p in self._generator_presets:
                if p["label"] == "default":
                    preset = p
                    break
            if preset is None:
                preset = self._generator_presets[0]
            generated = self._generate_password(preset)
            if generated:
                kpu.set_clipboard(generated)
                self.info(f"Generated password copied to clipboard (preset: {preset['label']})")
            return

        # Status command - refresh catalog to show current status
        if item.category() == self.ITEMCAT_STATUS:
            state = self._get_state()
            self.info(f"Bitwarden Status: {self._format_status_desc(state)}")
            self.on_catalog()
            return

        if item.category() != self.ITEMCAT_RESULT:
            return

        # Credential item actions: default is copy password; others copy username, TOTP, or open URL
        result = json.loads(item.data_bag())
        login = result.get("login") or {}
        if action and action.name() == self.ACTION_OPEN_URL:
            uris = login.get("uris") or []
            uri = (uris[0] or {}).get("uri", "") if uris else ""
            if uri:
                kpu.shell_execute(uri, verb='open', detect_nongui=True, api_flags=None, terminal_cmd=None, show=-1)
            else:
                self.warn("No URL configured for this credential")
        elif action and action.name() == self.ACTION_COPY_USER:
            kpu.set_clipboard(login.get("username") or "")
        elif action and action.name() == self.ACTION_COPY_TOPT:
            opener = kpnet.build_urllib_opener()
            url = self.API_URL + "/object/totp/" + str(result.get("id") or "")
            with opener.open(url, timeout=10) as conn:
                response = conn.read()
            totp_code = self._parse_api_response(response)
            if isinstance(totp_code, str):
                kpu.set_clipboard(totp_code)
        else:
            kpu.set_clipboard(login.get("password") or "")

    def _parse_api_response(self, response):
        try:
            json_object = json.loads(response)
            return json_object["data"]["data"]
        except Exception:
            return []

    def _format_status_desc(self, state, interactive=False):
        if state == "unlocked":
            return "Vault is UNLOCKED - Ready to use" if interactive else "Server Running - Vault UNLOCKED"
        if state == "locked":
            return "Vault is LOCKED - Select 'Bitwarden: Search' to unlock" if interactive else "Server Running - Vault LOCKED"
        if state == "unauthenticated":
            return "CLI NOT LOGGED IN - Run 'bw login' in terminal"
        if self._last_server_error and "not logged in" in self._last_server_error.lower():
            return "CLI NOT LOGGED IN - Run 'bw login' in terminal"
        return "Server Not Running (auto-starts on search)" if interactive else "Server Not Running"

    def _get_state(self, timeout=2):
        """Check server and vault status in a single API call.
        Returns: 'unlocked', 'locked', 'unauthenticated', or 'stopped'.
        """
        try:
            opener = kpnet.build_urllib_opener()
            with opener.open(self.API_URL + "/status", timeout=timeout) as conn:
                response = conn.read().decode("utf-8", errors="replace")
            data = json.loads(response)
            template = (data.get("data") or {}).get("template") or {}
            status = (template.get("status") or data.get("status") or "").lower()
            if status in ("unlocked", "locked", "unauthenticated"):
                self._known_state = status
                return status
        except urllib.error.HTTPError as exc:
            if exc.code in (400, 401, 403):
                self._known_state = "locked"
                return "locked"
            self._known_state = "stopped"
            return "stopped"
        except Exception:
            self._known_state = "stopped"
            return "stopped"

        # Server responded on /status without a recognized template.status; probe /list/object/items
        try:
            opener = kpnet.build_urllib_opener()
            with opener.open(self.API_URL + "/list/object/items", timeout=timeout) as conn:
                conn.read()
            self._known_state = "unlocked"
            return "unlocked"
        except urllib.error.HTTPError as exc:
            if exc.code in (400, 401, 403):
                self._known_state = "locked"
                return "locked"
        except Exception:
            pass
        self._known_state = "locked"
        return "locked"

    def _is_server_running(self):
        return self._get_state() != "stopped"

    def _get_vault_status(self):
        state = self._get_state()
        return "unknown" if state == "stopped" else state

    def _is_vault_locked(self):
        return self._get_state() != "unlocked"

    def _resolve_bw_executable(self):
        configured = (self.BW_EXECUTABLE_PATH or "bw").strip()
        if os.path.isfile(configured):
            return configured
        found = shutil.which(configured)
        if found:
            return found
        if configured.lower() in ("bw", "bw.exe"):
            candidates = [
                os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\WinGet\Links\bw.exe"),
                os.path.expandvars(r"%PROGRAMDATA%\chocolatey\bin\bw.exe"),
                os.path.expandvars(r"%USERPROFILE%\scoop\shims\bw.exe"),
            ]
            for candidate in candidates:
                if os.path.isfile(candidate):
                    return candidate
        return configured

    def _drain_stderr(self, proc):
        try:
            for raw_line in proc.stderr:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if line:
                    self._last_server_error = line
        except Exception:
            pass

    def _ensure_server_running(self, refresh_catalog=False):
        """Ensure bw serve is running (starting it if needed) and return current state."""
        state = self._get_state(timeout=1.5)
        if state != "stopped":
            return state
        return self._start_server(refresh_catalog=refresh_catalog)

    def _stop_server(self):
        """Stop the Bitwarden API server."""
        with self._server_lock:
            self._cached_results = []
            self._known_state = "stopped"
            self._last_server_error = ""
            if self._server_process and self._server_process.poll() is None:
                self._server_process.terminate()
                self._server_process = None
                self.info("Bitwarden server stopped")
            else:
                try:
                    subprocess.run(
                        ["taskkill", "/F", "/IM", "bw.exe"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL
                    )
                    self.info("Bitwarden server stopped")
                except Exception as exc:
                    self.err(f"Failed to stop Bitwarden server: {exc}")
        self.on_catalog()

    def _start_server(self, refresh_catalog=True):
        """Start the Bitwarden API server (bw serve) in the background and return state."""
        with self._server_lock:
            state = self._get_state(timeout=1.0)
            if state != "stopped":
                return state

            self._last_server_error = ""
            bw_exe = self._resolve_bw_executable()
            try:
                creationflags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0
                proc = subprocess.Popen(
                    [bw_exe, "serve"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    creationflags=creationflags
                )
                self._server_process = proc
                reader = threading.Thread(target=self._drain_stderr, args=(proc,), daemon=True)
                reader.start()

                # Poll every 0.2s (up to 6s) for server readiness or immediate CLI exit
                deadline = time.monotonic() + 6.0
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        reader.join(timeout=0.3)
                        err_detail = self._last_server_error or f"bw serve exited with code {proc.returncode}"
                        self.err(f"Bitwarden server failed to start: {err_detail}")
                        self._known_state = "stopped"
                        break
                    state = self._get_state(timeout=1.0)
                    if state != "stopped":
                        self.info("Bitwarden server started successfully")
                        break
                    time.sleep(0.2)
                else:
                    state = self._get_state(timeout=1.0)
                    if state == "stopped":
                        self.warn(f"Bitwarden server did not respond in time ({self._last_server_error or 'timeout'})")
            except Exception as exc:
                self._last_server_error = str(exc)
                self._known_state = "stopped"
                state = "stopped"
                self.err(f"Failed to start Bitwarden server: {exc}")

        if state == "locked" and self.UNLOCK_METHOD in ("password_file", "password_env"):
            if self._auto_unlock(refresh_catalog=False, sync_async=True):
                state = "unlocked"

        if refresh_catalog:
            self.on_catalog()
        elif state != "stopped":
            threading.Thread(target=self.on_catalog, daemon=True).start()

        return state

    def _auto_unlock(self, refresh_catalog=True, sync_async=False):
        """Auto-unlock vault using configured method (password_file or password_env)."""
        password = None

        if self.UNLOCK_METHOD == "password_file" and self.UNLOCK_PASSWORD_FILE:
            try:
                with open(self.UNLOCK_PASSWORD_FILE, "r", encoding="utf-8") as f:
                    password = f.read().strip()
            except Exception as exc:
                self.err(f"Failed to read password file: {exc}")
                return False

        elif self.UNLOCK_METHOD == "password_env":
            password = os.environ.get(self.UNLOCK_PASSWORD_ENV)
            if not password:
                self.warn(f"Environment variable {self.UNLOCK_PASSWORD_ENV} not set")
                return False

        if password:
            ok, _ = self._unlock_vault(password, refresh_catalog=refresh_catalog, sync_async=sync_async)
            return ok
        return False

    def _post_unlock_maintenance(self, refresh_catalog):
        self._sync_vault()
        if refresh_catalog:
            self.on_catalog()

    def _unlock_vault(self, password, refresh_catalog=True, sync_async=False):
        """Unlock the vault with the provided password. Returns (success_bool, error_message)."""
        try:
            payload = json.dumps({"password": password}).encode("utf-8")
            req = urllib.request.Request(
                self.API_URL + "/unlock",
                data=payload,
                headers={"Content-Type": "application/json"},
            )

            opener = kpnet.build_urllib_opener()
            with opener.open(req, timeout=30) as response:
                response_body = response.read().decode("utf-8", errors="replace")
            result = json.loads(response_body)
            if not result.get("success", False):
                msg = result.get("message") or "Failed to unlock vault"
                self.warn(f"Failed to unlock vault: {msg}")
                return False, msg

            # Verify status (usually immediate; retry briefly if needed)
            status = self._get_state(timeout=2)
            if status != "unlocked":
                time.sleep(0.25)
                status = self._get_state(timeout=2)

            if status == "unlocked":
                self.info("Vault unlocked successfully")
                if sync_async:
                    threading.Thread(
                        target=self._post_unlock_maintenance,
                        args=(True,),
                        daemon=True
                    ).start()
                else:
                    self._sync_vault()
                    if refresh_catalog:
                        self.on_catalog()
                return True, ""

            msg = f"Vault remained {status} after unlock"
            self.warn(msg)
            return False, msg
        except urllib.error.HTTPError as exc:
            msg = "Incorrect master password"
            try:
                error_body = exc.read().decode("utf-8", errors="replace")
                err_json = json.loads(error_body)
                if err_json.get("message"):
                    msg = err_json["message"]
            except Exception:
                pass
            self.err(f"Unlock failed: {msg}")
            return False, msg
        except Exception as exc:
            msg = str(exc)
            self.err(f"Failed to unlock vault: {msg}")
            return False, msg

    def _sync_vault(self):
        """Sync vault with server."""
        try:
            opener = kpnet.build_urllib_opener()
            with opener.open(self.API_URL + "/sync", data=b"", timeout=30) as conn:
                conn.read()
        except Exception:
            pass  # Ignore sync errors

    def _generate_password(self, preset):
        """Call /generate API with preset params. Returns generated string or None on error."""
        try:
            state = self._ensure_server_running(refresh_catalog=False)
            if state == "stopped":
                return None

            params = {}
            if preset["type"] == "passphrase":
                params["passphrase"] = "true"
                params["words"] = str(preset.get("words", 3))
                params["separator"] = preset.get("separator", "-")
                if preset.get("capitalize"):
                    params["capitalize"] = "true"
                if preset.get("include_number"):
                    params["includeNumber"] = "true"
            else:
                params["length"] = str(preset.get("length", 16))
                # API treats param *presence* as true; only include when enabled
                if preset.get("uppercase", True):
                    params["uppercase"] = "true"
                if preset.get("lowercase", True):
                    params["lowercase"] = "true"
                if preset.get("numbers", True):
                    params["number"] = "true"
                if preset.get("special", False):
                    params["special"] = "true"

            query = urllib.parse.urlencode(params)
            opener = kpnet.build_urllib_opener()
            with opener.open(f"{self.API_URL}/generate?{query}", timeout=10) as conn:
                response = json.loads(conn.read().decode("utf-8"))
                if response.get("success"):
                    return response.get("data", {}).get("data", "")
                self.err(f"Generate failed: {response}")
        except Exception as exc:
            self.err(f"Failed to generate password: {str(exc)}")
        return None

