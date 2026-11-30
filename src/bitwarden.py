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
        self._cached_results = []

    def on_start(self):
        self._read_config()

        # Auto-start server if configured
        if self.AUTO_START_SERVER:
            if not self._is_server_running():
                self._start_server()
            # Auto-unlock if configured and server is running (but locked)
            if self.UNLOCK_METHOD != "none" and self.UNLOCK_METHOD != "prompt":
                self._auto_unlock()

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
            settings = self.load_settings()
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

        # Check server and vault status (used for catalog commands and optional static cache)
        server_running = self._is_server_running()
        vault_locked = self._is_vault_locked() if server_running else False

        if self.CREDENTIAL_RETRIVAL == "static" and server_running and not vault_locked:
            self._load_cached_results()
        else:
            self._cached_results = []

        if server_running:
            vault_status = 'locked' if vault_locked else 'unlocked'
            status_desc = f"Server Running - Vault {vault_status.upper()}"
        else:
            status_desc = "Server Not Running"

        # Add scoped Search command (always visible; credentials are never added to root catalog)
        catalog.append(self.create_item(
            category=self.ITEMCAT_SEARCH,
            label="Bitwarden: Search",
            short_desc="Search credentials in Bitwarden vault",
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

        # Add Unlock command if vault is locked
        if server_running and vault_locked:
            catalog.append(self.create_item(
                category=self.ITEMCAT_UNLOCK,
                label="Unlock Bitwarden",
                short_desc="Enter master password to unlock vault",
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
            return

        # Handle scoped Bitwarden search command
        if len(items_chain) == 1 and items_chain[0].category() == self.ITEMCAT_SEARCH:
            query = user_input.strip()
            if not query:
                return
            self._suggest_search(query)
            return

        # Handle unlock command with password input
        if len(items_chain) == 1 and items_chain[0].category() == self.ITEMCAT_UNLOCK:
            if user_input:
                # User has typed a password, show confirmation item
                suggestions = [self.create_item(
                    category=self.ITEMCAT_UNLOCK,
                    label="Unlock Vault",
                    short_desc="Press Enter to unlock with provided password",
                    target=user_input,
                    args_hint=kp.ItemArgsHint.FORBIDDEN,
                    hit_hint=kp.ItemHitHint.IGNORE)]
                self.set_suggestions(suggestions, kp.Match.ANY, kp.Sort.NONE)
            return

        # Handle generate command - show preset sub-items
        if items_chain[0].category() == self.ITEMCAT_GENERATE:
            # Always reload presets here so new INI sections appear immediately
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
            server_running = self._is_server_running()
            if server_running:
                vault_status = self._get_vault_status()
                if vault_status == 'locked':
                    status_desc = "Vault is LOCKED - Press Enter to refresh"
                elif vault_status == 'unlocked':
                    status_desc = "Vault is UNLOCKED - Ready to use"
                else:
                    status_desc = "Vault status unknown"
            else:
                status_desc = "Server Not Running"
            # Show a single item with the current status
            # This replaces the static catalog item with dynamic status
            suggestions = [self.create_item(
                category=self.ITEMCAT_STATUS,
                label="Bitwarden Status",
                short_desc=status_desc,
                target="status",
                args_hint=kp.ItemArgsHint.ACCEPTED,
                hit_hint=kp.ItemHitHint.NOARGS)]
            self.set_suggestions(suggestions, kp.Match.ANY, kp.Sort.NONE)
            return

    def _suggest_search(self, query):
        if self.CREDENTIAL_RETRIVAL == "static":
            if not self._cached_results:
                if not self._is_server_running():
                    self.set_suggestions([self.create_error_item(
                        label="Bitwarden server is not running",
                        short_desc="Run 'Start Bitwarden Server' first")],
                        kp.Match.ANY, kp.Sort.NONE)
                    return
                if self._is_vault_locked():
                    self.set_suggestions([self.create_error_item(
                        label="Bitwarden vault is locked",
                        short_desc="Run 'Unlock Bitwarden' first")],
                        kp.Match.ANY, kp.Sort.NONE)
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

        sanitized_input = urllib.parse.quote(query)
        try:
            opener = kpnet.build_urllib_opener()
            url = self.API_URL + "/list/object/items?search=" + sanitized_input
            with opener.open(url, timeout=10) as conn:
                response = conn.read()
            if self.should_terminate():
                return
            results = self._parse_api_response(response)
        except urllib.error.HTTPError as exc:
            if exc.code in (400, 401, 403) and self._is_vault_locked():
                self.set_suggestions([self.create_error_item(
                    label="Bitwarden vault is locked",
                    short_desc="Run 'Unlock Bitwarden' first")],
                    kp.Match.ANY, kp.Sort.NONE)
                return
            self.set_suggestions([self.create_error_item(
                label=query, short_desc=str(exc))],
                kp.Match.ANY, kp.Sort.NONE)
            return
        except Exception as exc:
            if not self._is_server_running():
                self.set_suggestions([self.create_error_item(
                    label="Bitwarden server is not running",
                    short_desc="Run 'Start Bitwarden Server' first")],
                    kp.Match.ANY, kp.Sort.NONE)
                return
            if self._is_vault_locked():
                self.set_suggestions([self.create_error_item(
                    label="Bitwarden vault is locked",
                    short_desc="Run 'Unlock Bitwarden' first")],
                    kp.Match.ANY, kp.Sort.NONE)
                return
            self.set_suggestions([self.create_error_item(
                label=query, short_desc=f"Error: {exc}")],
                kp.Match.ANY, kp.Sort.NONE)
            return

        if not isinstance(results, list):
            results = []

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

    def on_execute(self, item, action):
        if item.category() == self.ITEMCAT_SEARCH:
            return

        # lock / unlock
        if item.category() == self.ITEMCAT_LOCK:
            parsed = urllib.parse.urlparse(self.API_URL)
            conn = http.client.HTTPConnection(parsed.hostname, parsed.port or 80)
            payload = ''
            headers = {}
            conn.request("POST", "/lock", payload, headers)
            res = conn.getresponse()
            data = res.read()
            self._cached_results = []
            self.info("Vault locked successfully")
            # Refresh catalog to update status display
            self.on_catalog()
            return

        # Start Server command
        if item.category() == self.ITEMCAT_START_SERVER:
            self._start_server()
            return

        # Stop Server command
        if item.category() == self.ITEMCAT_STOP_SERVER:
            self._stop_server()
            return

        # Unlock command with password
        if item.category() == self.ITEMCAT_UNLOCK:
            password = item.target()
            if password:
                self._unlock_vault(password)
            # Note: _unlock_vault already calls on_catalog() on success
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
            # Reload to ensure we have the latest presets
            self._load_generator_presets()
            if not self._generator_presets:
                self.warn("No generator presets configured")
                return
            # Prefer preset named "default", otherwise use the first one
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
            # Show notification with current status
            server_running = self._is_server_running()
            if server_running:
                vault_status = self._get_vault_status()
                self.info(f"Bitwarden Status: Server Running - Vault {vault_status.upper()}")
            else:
                self.info("Bitwarden Status: Server Not Running")
            # Refresh catalog to update status display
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

    def _is_server_running(self):
        """Check if the Bitwarden API server is running."""
        try:
            opener = kpnet.build_urllib_opener()
            with opener.open(self.API_URL + "/status", timeout=3) as conn:
                return True
        except Exception:
            return False

    def _get_vault_status(self):
        """Get vault status from /status API. Returns: 'locked', 'unlocked', or 'unknown'."""
        try:
            opener = kpnet.build_urllib_opener()
            with opener.open(self.API_URL + "/status", timeout=3) as conn:
                response = conn.read().decode('utf-8')
                data = json.loads(response)
                # Status is at data.template.status
                status = data.get('data', {}).get('template', {}).get('status', '').lower()
                if status in ('locked', 'unlocked'):
                    return status
        except Exception:
            pass
        return 'unknown'

    def _is_vault_locked(self):
        """Check if the vault is locked (server running but not accessible)."""
        status = self._get_vault_status()
        if status == 'locked':
            return True
        if status == 'unlocked':
            return False
        # Fallback to testing /list/object/items endpoint
        try:
            opener = kpnet.build_urllib_opener()
            with opener.open(self.API_URL + "/list/object/items", timeout=3) as conn:
                return False
        except urllib.error.HTTPError as exc:
            if exc.code in (400, 401, 403):
                return True
            return False
        except Exception:
            return True

    def _stop_server(self):
        """Stop the Bitwarden API server."""
        # First try to stop the process we started ourselves
        if self._server_process and self._server_process.poll() is None:
            self._server_process.terminate()
            self._server_process = None
            self.info("Bitwarden server stopped")
            self.on_catalog()
            return
        # Fall back to killing any bw.exe process running serve
        try:
            subprocess.run(
                ["taskkill", "/F", "/IM", "bw.exe"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )
            self.info("Bitwarden server stopped")
        except Exception as exc:
            self.err(f"Failed to stop Bitwarden server: {str(exc)}")
        self.on_catalog()

    def _start_server(self):
        """Start the Bitwarden API server (bw serve) in the background."""
        try:
            # Use Popen to start the server in background without blocking
            # The server will use the existing BW_SESSION if available
            creationflags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, 'CREATE_NO_WINDOW') else 0
            self._server_process = subprocess.Popen(
                [self.BW_EXECUTABLE_PATH, "serve"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=creationflags
            )
            # Wait a moment for server to start
            time.sleep(2)
            if self._is_server_running():
                self.info("Bitwarden server started successfully")
            else:
                self.warn("Bitwarden server may not have started properly")
            self.on_catalog()
        except Exception as exc:
            self.err(f"Failed to start Bitwarden server: {str(exc)}")

    def _auto_unlock(self):
        """Auto-unlock vault using configured method (password_file or password_env)."""
        password = None

        if self.UNLOCK_METHOD == "password_file" and self.UNLOCK_PASSWORD_FILE:
            try:
                with open(self.UNLOCK_PASSWORD_FILE, 'r') as f:
                    password = f.read().strip()
            except Exception as exc:
                self.err(f"Failed to read password file: {str(exc)}")
                return

        elif self.UNLOCK_METHOD == "password_env":
            password = os.environ.get(self.UNLOCK_PASSWORD_ENV)
            if not password:
                self.warn(f"Environment variable {self.UNLOCK_PASSWORD_ENV} not set")
                return

        if password:
            self._unlock_vault(password)

    def _unlock_vault(self, password):
        """Unlock the vault with the provided password."""
        try:
            # Use the API to unlock
            data = {'password': password}
            data = json.dumps(data).encode('utf-8')
            req = urllib.request.Request(self.API_URL + "/unlock", data)
            req.add_header('Content-Type', 'application/json')

            with urllib.request.urlopen(req, timeout=30) as response:
                response_body = response.read().decode('utf-8')
                self.info(f"Unlock response: {response_body}")
                result = json.loads(response_body)
                # Bitwarden API returns success or status field
                success = result.get("success", False)
                if success:
                    # Verify vault is actually unlocked by checking status
                    time.sleep(0.5)  # Brief wait for server to update
                    status = self._get_vault_status()
                    self.info(f"Vault status after unlock: {status}")
                    if status == 'unlocked':
                        self.info("Vault unlocked successfully")
                        # Sync with server after unlock
                        self._sync_vault()
                        # Force catalog refresh to update status display
                        self.on_catalog()
                    else:
                        self.warn(f"Unlock reported success but vault is still {status}")
                else:
                    self.warn(f"Failed to unlock vault: {result}")
        except urllib.error.HTTPError as exc:
            error_body = exc.read().decode('utf-8')
            self.err(f"Unlock failed: {error_body}")
        except Exception as exc:
            self.err(f"Failed to unlock vault: {str(exc)}")

    def _sync_vault(self):
        """Sync vault with server."""
        try:
            opener = kpnet.build_urllib_opener()
            with opener.open(self.API_URL + "/sync", data=b'', timeout=30) as conn:
                conn.read()
        except:
            pass  # Ignore sync errors

    def _generate_password(self, preset):
        """Call /generate API with preset params. Returns generated string or None on error."""
        try:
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

