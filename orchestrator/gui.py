import json
import os
import subprocess
import sys
import threading
import ctypes
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk


ROOT = Path(__file__).resolve().parents[1]
RUN_SCAN = ROOT / "orchestrator" / "run_scan.py"
OUTPUT_DIR = ROOT / "output"


class ScannerGUI(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.option_add("*HighlightThickness", 0)
        self.title("Scanner de Infraestructura - NetStrikerJS")
        self.geometry("1280x860")
        self.minsize(1080, 720)
        self.configure(bg="#050b16")

        self.domain_var = tk.StringVar(value="example.com")
        self.max_retries_var = tk.IntVar(value=1)
        self.base_delay_var = tk.DoubleVar(value=1.0)
        self.rate_limit_var = tk.IntVar(value=200)
        self.timeout_var = tk.IntVar(value=240)
        self.proxies_file_var = tk.StringVar(value="")
        self.status_var = tk.StringVar(value="Listo")
        self.info_vars: dict[str, tk.StringVar] = {}
        self.tab_frames: dict[str, tk.Frame] = {}
        self.tab_buttons: dict[str, tk.Button] = {}
        self.active_tab: str | None = None

        self._build_ui()

    def _build_ui(self) -> None:
        style = ttk.Style(self)
        if "clam" in style.theme_names():
            style.theme_use("clam")

        # Tema neon azul estilo consola.
        style.configure("TFrame", background="#050b16")
        style.configure("App.TFrame", background="#050b16")
        style.configure(
            "Panel.TLabelframe",
            background="#0c1a30",
            foreground="#6bc1ff",
            borderwidth=1,
            relief="solid",
            bordercolor="#2e67a8",
            lightcolor="#2e67a8",
            darkcolor="#1b3f6e",
        )
        style.configure("Panel.TLabelframe.Label", background="#0c1a30", foreground="#6bc1ff")
        style.configure("TLabel", background="#050b16", foreground="#d8ecff")
        style.configure("Title.TLabel", background="#050b16", foreground="#4ea9ff", font=("Consolas", 18, "bold"))
        style.configure("Subtitle.TLabel", background="#050b16", foreground="#9acbff", font=("Consolas", 10))
        style.configure("StatName.TLabel", background="#11233d", foreground="#87c9ff", font=("Consolas", 9, "bold"))
        style.configure("StatValue.TLabel", background="#11233d", foreground="#edf7ff", font=("Consolas", 10))
        style.configure(
            "Primary.TButton",
            font=("Consolas", 10, "bold"),
            background="#1f6fe5",
            foreground="#f4f9ff",
            bordercolor="#3f8eff",
            lightcolor="#3f8eff",
            darkcolor="#124ca4",
            focuscolor="#61adff",
            padding=7,
        )
        style.map(
            "Primary.TButton",
            background=[("active", "#2e85ff"), ("pressed", "#165bc9")],
            foreground=[("disabled", "#b8c9dd")],
        )
        style.configure(
            "Secondary.TButton",
            font=("Consolas", 10),
            background="#15345f",
            foreground="#e2f2ff",
            bordercolor="#2e67a8",
            lightcolor="#2e67a8",
            darkcolor="#0f2647",
            focuscolor="#4e97ed",
            padding=6,
        )
        style.map("Secondary.TButton", background=[("active", "#1f4f8f"), ("pressed", "#123765")])
        style.configure(
            "TEntry",
            fieldbackground="#0f213d",
            foreground="#e6f4ff",
            bordercolor="#2b5f9e",
            lightcolor="#2b5f9e",
            darkcolor="#1a3d69",
            insertcolor="#9bd0ff",
        )
        style.configure("StatName.TLabel", background="#0f1f37", foreground="#87c9ff", font=("Consolas", 9, "bold"))
        style.configure("StatValue.TLabel", background="#0f1f37", foreground="#edf7ff", font=("Consolas", 10))
        style.configure(
            "Treeview",
            background="#0b1a30",
            fieldbackground="#0b1a30",
            foreground="#d9ecff",
            borderwidth=0,
            relief="flat",
            bordercolor="#0b1a30",
            lightcolor="#0b1a30",
            darkcolor="#0b1a30",
        )
        style.configure(
            "Treeview.Heading",
            background="#11315c",
            foreground="#9ed2ff",
            borderwidth=0,
            relief="flat",
            bordercolor="#11315c",
            lightcolor="#11315c",
            darkcolor="#11315c",
            font=("Consolas", 10, "bold"),
        )
        style.map("Treeview", background=[("selected", "#1f4f8f")], foreground=[("selected", "#ffffff")])
        style.configure("Vertical.TScrollbar", background="#16335d", troughcolor="#09162a", arrowcolor="#9fd2ff", relief="flat", borderwidth=0)

        root_frame = ttk.Frame(self, padding=12, style="App.TFrame")

        root_frame.pack(fill=tk.BOTH, expand=True)

        title = ttk.Label(
            root_frame,
            text="Scanner de Infraestructura y Servicios Web \nNetStrikerJS",
            style="Title.TLabel",
        )
        title.pack(anchor=tk.W)

        subtitle = ttk.Label(
            root_frame,
            text="Inserta dominio y visualiza resultados tecnicos en tiempo real.",
            style="Subtitle.TLabel",
        )
        subtitle.pack(anchor=tk.W, pady=(2, 10))

        form = tk.Frame(root_frame, bg="#0c1a30", highlightthickness=0, bd=0)
        form.pack(fill=tk.X, padx=2, pady=(0, 10))

        tk.Label(
            form,
            text="Parametros de Escaneo",
            bg="#0c1a30",
            fg="#6bc1ff",
            font=("Consolas", 10, "bold"),
            anchor="w",
            padx=8,
        ).grid(row=0, column=0, columnspan=5, sticky="we", pady=(4, 2))

        tk.Label(form, text="Dominio", bg="#0c1a30", fg="#d8ecff", font=("Consolas", 10), bd=0).grid(row=1, column=0, sticky=tk.W, padx=8, pady=6)
        self._create_dark_entry(form, self.domain_var, width=45).grid(row=1, column=1, sticky=tk.W, padx=8, pady=6)

        tk.Label(form, text="Max retries", bg="#0c1a30", fg="#d8ecff", font=("Consolas", 10), bd=0).grid(row=1, column=2, sticky=tk.W, padx=8, pady=6)
        self._create_dark_entry(form, self.max_retries_var, width=8).grid(row=1, column=3, sticky=tk.W, padx=8, pady=6)
        tk.Label(form, text="Base delay", bg="#0c1a30", fg="#d8ecff", font=("Consolas", 10), bd=0).grid(row=2, column=0, sticky=tk.W, padx=8, pady=6)
        self._create_dark_entry(form, self.base_delay_var, width=12).grid(row=2, column=1, sticky=tk.W, padx=8, pady=6)

        tk.Label(form, text="Rate limit (ms)", bg="#0c1a30", fg="#d8ecff", font=("Consolas", 10), bd=0).grid(row=2, column=2, sticky=tk.W, padx=8, pady=6)
        self._create_dark_entry(form, self.rate_limit_var, width=8).grid(row=2, column=3, sticky=tk.W, padx=8, pady=6)

        tk.Label(form, text="Timeout modulo (s)", bg="#0c1a30", fg="#d8ecff", font=("Consolas", 10), bd=0).grid(row=3, column=0, sticky=tk.W, padx=8, pady=6)
        self._create_dark_entry(form, self.timeout_var, width=12).grid(row=3, column=1, sticky=tk.W, padx=8, pady=6)

        tk.Label(form, text="Archivo proxies (opcional)", bg="#0c1a30", fg="#d8ecff", font=("Consolas", 10), bd=0).grid(row=3, column=2, sticky=tk.W, padx=8, pady=6)
        proxy_entry = self._create_dark_entry(form, self.proxies_file_var, width=30)
        proxy_entry.grid(row=3, column=3, sticky=tk.W, padx=8, pady=6)

        ttk.Button(form, text="Buscar", command=self._pick_proxies_file, style="Secondary.TButton").grid(row=3, column=4, sticky=tk.W, padx=8, pady=6)

        actions = ttk.Frame(root_frame)
        actions.pack(fill=tk.X, pady=(0, 10))

        self.run_button = ttk.Button(actions, text="Ejecutar escaneo", command=self._run_scan_async, style="Primary.TButton")
        self.run_button.pack(side=tk.LEFT)

        ttk.Button(actions, text="Abrir final_report.json", command=self._open_json_output, style="Secondary.TButton").pack(side=tk.LEFT, padx=8)
        ttk.Button(actions, text="Abrir carpeta output", command=self._open_output_folder, style="Secondary.TButton").pack(side=tk.LEFT)

        stats_frame = tk.Frame(root_frame, bg="#0c1a30", highlightthickness=0, bd=0)
        stats_frame.pack(fill=tk.X, pady=(0, 10))
        tk.Label(
            stats_frame,
            text="Resumen Ejecutivo",
            bg="#0c1a30",
            fg="#6bc1ff",
            font=("Consolas", 10, "bold"),
            anchor="w",
            padx=8,
        ).pack(fill=tk.X, pady=(4, 2))
        stats_grid = tk.Frame(stats_frame, bg="#0c1a30", bd=0, highlightthickness=0)
        stats_grid.pack(fill=tk.X, padx=4, pady=(0, 4))
        self._build_info_grid(stats_grid)

        tabs_wrap = tk.Frame(root_frame, bg="#050b16", bd=0, highlightthickness=0)
        tabs_wrap.pack(fill=tk.BOTH, expand=True)
        tab_bar = tk.Frame(tabs_wrap, bg="#050b16", bd=0, highlightthickness=0)
        tab_bar.pack(fill=tk.X)
        tab_content = tk.Frame(tabs_wrap, bg="#050b16", bd=0, highlightthickness=0)
        tab_content.pack(fill=tk.BOTH, expand=True)

        tab_defs = [
            ("overview", "Resumen Detallado"),
            ("ports", "Puertos y Servicios"),
            ("routes", "Rutas y Paneles"),
            ("api", "APIs y Endpoints"),
            ("infra", "Infraestructura"),
            ("modules", "Estado de Modulos"),
            ("json", "JSON Raw"),
        ]

        for key, text in tab_defs:
            btn = tk.Button(
                tab_bar,
                text=text,
                bg="#122746",
                fg="#b8dfff",
                activebackground="#1a3f71",
                activeforeground="#f5fbff",
                relief="flat",
                bd=0,
                highlightthickness=0,
                padx=14,
                pady=7,
                font=("Consolas", 10, "bold"),
                command=lambda k=key: self._select_tab(k),
            )
            btn.pack(side=tk.LEFT, padx=(0, 2), pady=0)
            self.tab_buttons[key] = btn

            frame = tk.Frame(tab_content, bg="#050b16", bd=0, highlightthickness=0)
            self.tab_frames[key] = frame

        tab_overview = self.tab_frames["overview"]
        tab_ports = self.tab_frames["ports"]
        tab_routes = self.tab_frames["routes"]
        tab_api = self.tab_frames["api"]
        tab_infra = self.tab_frames["infra"]
        tab_modules = self.tab_frames["modules"]
        tab_json = self.tab_frames["json"]

        self.summary_text = self._create_text_panel(tab_overview)
        self.summary_text.configure(state=tk.DISABLED)

        self.ports_tree = self._create_tree(
            tab_ports,
            columns=("port", "state", "service", "banner"),
            headings=("Puerto", "Estado", "Servicio", "Version/Banner"),
            widths=(80, 90, 180, 720),
        )

        self.routes_tree = self._create_tree(
            tab_routes,
            columns=("path", "status", "category"),
            headings=("Ruta", "HTTP", "Categoria"),
            widths=(760, 100, 180),
        )

        self.apis_tree = self._create_tree(
            tab_api,
            columns=("type", "value"),
            headings=("Tipo", "Endpoint/API"),
            widths=(180, 860),
        )

        self.infra_text = self._create_text_panel(tab_infra)

        self.modules_tree = self._create_tree(
            tab_modules,
            columns=("module", "ok", "attempts", "returncode", "detail"),
            headings=("Modulo", "OK", "Intentos", "RC", "Detalle"),
            widths=(180, 80, 90, 90, 730),
        )

        self.output_text = self._create_text_panel(tab_json)

        self._select_tab("overview")

        status_bar = ttk.Label(root_frame, textvariable=self.status_var, anchor=tk.W)
        status_bar.pack(fill=tk.X, pady=(8, 0))

    def _build_info_grid(self, parent: ttk.LabelFrame) -> None:
        fields = [
            ("domain", "Dominio"),
            ("ip", "IP"),
            ("server", "Servidor web + version"),
            ("provider", "Hosting / proveedor"),
            ("os_versions", "Sistema operativo / versiones"),
            ("languages", "Lenguajes detectados"),
            ("tech", "Tecnologias web"),
            ("frameworks", "Frameworks"),
            ("cms", "CMS"),
            ("libs", "Librerias visibles"),
            ("db", "Base de datos + WAF + CDN"),
            ("services", "Servicios corriendo"),
        ]

        for idx, (key, label) in enumerate(fields):
            row = idx // 2
            col = (idx % 2) * 2
            box = ttk.Frame(parent, style="App.TFrame")
            box.grid(row=row, column=col, columnspan=2, sticky="nsew", padx=6, pady=4)
            inner = tk.Frame(box, bg="#0f1f37", highlightthickness=0, bd=0)
            inner.pack(fill=tk.X, expand=True)
            tk.Label(
                inner,
                text=label,
                bg="#0f1f37",
                fg="#87c9ff",
                font=("Consolas", 9, "bold"),
                anchor="w",
                bd=0,
            ).pack(anchor=tk.W, fill=tk.X, padx=8, pady=(5, 0))
            var = tk.StringVar(value="N/A")
            self.info_vars[key] = var
            tk.Label(
                inner,
                textvariable=var,
                bg="#0f1f37",
                fg="#edf7ff",
                font=("Consolas", 10),
                anchor="w",
                wraplength=530,
                bd=0,
            ).pack(anchor=tk.W, fill=tk.X, padx=8, pady=(0, 6))

        parent.columnconfigure(0, weight=1)
        parent.columnconfigure(2, weight=1)

    def _create_tree(self, parent: ttk.Frame, columns: tuple[str, ...], headings: tuple[str, ...], widths: tuple[int, ...]) -> ttk.Treeview:
        frame = tk.Frame(parent, bg="#091a31", bd=0, highlightthickness=0)
        frame.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)
        tree = ttk.Treeview(frame, columns=columns, show="headings", style="Treeview")
        for col, head, width in zip(columns, headings, widths):
            tree.heading(col, text=head)
            tree.column(col, width=width, anchor=tk.W, stretch=True)
        yscroll = tk.Scrollbar(
            frame,
            orient=tk.VERTICAL,
            command=tree.yview,
            bg="#173865",
            activebackground="#2b5f9e",
            troughcolor="#09162a",
            relief="flat",
            bd=0,
            highlightthickness=0,
            highlightbackground="#09162a",
            width=14,
        )
        tree.configure(yscrollcommand=yscroll.set)
        tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        yscroll.pack(side=tk.RIGHT, fill=tk.Y)
        return tree

    def _create_text_panel(self, parent: tk.Frame) -> tk.Text:
        frame = tk.Frame(parent, bg="#091a31", bd=0, highlightthickness=0)
        frame.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)
        text = tk.Text(
            frame,
            wrap=tk.WORD,
            bg="#091a31",
            fg="#d7ecff",
            insertbackground="#8ec8ff",
            font=("Consolas", 10),
            relief="flat",
            borderwidth=0,
            highlightthickness=0,
            highlightbackground="#091a31",
            highlightcolor="#091a31",
        )
        scroll = tk.Scrollbar(
            frame,
            orient=tk.VERTICAL,
            command=text.yview,
            bg="#173865",
            activebackground="#2b5f9e",
            troughcolor="#09162a",
            relief="flat",
            bd=0,
            highlightthickness=0,
            highlightbackground="#09162a",
            width=14,
        )
        text.configure(yscrollcommand=scroll.set)
        text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)
        return text

    def _create_dark_entry(self, parent: tk.Widget, variable: tk.StringVar, width: int) -> tk.Frame:
        frame = tk.Frame(parent, bg="#2b5f9e", bd=0, highlightthickness=0)
        entry = tk.Entry(
            frame,
            textvariable=variable,
            width=width,
            bg="#0f213d",
            fg="#e6f4ff",
            insertbackground="#8ec8ff",
            relief="flat",
            borderwidth=0,
            highlightthickness=0,
            font=("Consolas", 10),
        )
        entry.pack(fill=tk.BOTH, expand=True, padx=1, pady=1)
        return frame

    def _pick_proxies_file(self) -> None:
        chosen = filedialog.askopenfilename(
            title="Selecciona archivo de proxies",
            filetypes=[("Text", "*.txt"), ("All files", "*.*")],
            initialdir=str(ROOT / "orchestrator"),
        )
        if chosen:
            self.proxies_file_var.set(chosen)

    def _run_scan_async(self) -> None:
        domain = self.domain_var.get().strip()
        if not domain:
            messagebox.showwarning("Dominio requerido", "Debes ingresar un dominio.")
            return

        self.run_button.configure(state=tk.DISABLED)
        self.status_var.set("Ejecutando escaneo...")
        self._set_summary_text("Escaneo en curso. Espera resultados...\n\nSe mostraran puertos, versiones, tecnologias, CMS, APIs y rutas sensibles.")

        thread = threading.Thread(target=self._run_scan, daemon=True)
        thread.start()

    def _select_tab(self, key: str) -> None:
        if self.active_tab == key:
            return
        for k, frame in self.tab_frames.items():
            if k == key:
                frame.pack(fill=tk.BOTH, expand=True)
            else:
                frame.pack_forget()

        for k, btn in self.tab_buttons.items():
            if k == key:
                btn.configure(bg="#1e4f8d", fg="#f5fbff")
            else:
                btn.configure(bg="#122746", fg="#b8dfff")
        self.active_tab = key

    def _run_scan(self) -> None:
        cmd = [
            sys.executable,
            str(RUN_SCAN),
            "--domain",
            self.domain_var.get().strip(),
            "--authorized",
            "--max-retries",
            str(max(0, self.max_retries_var.get())),
            "--base-delay",
            str(max(0.0, self.base_delay_var.get())),
            "--rate-limit-ms",
            str(max(0, self.rate_limit_var.get())),
            "--module-timeout",
            str(max(30, self.timeout_var.get())),
        ]

        proxies = self.proxies_file_var.get().strip()
        if proxies:
            cmd.extend(["--proxies-file", proxies])

        try:
            proc = subprocess.run(
                cmd,
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=max(120, self.timeout_var.get() * 4),
                creationflags=self._no_window_flag(),
            )
            self.after(0, lambda: self._handle_scan_result(proc.returncode, proc.stdout, proc.stderr))
        except Exception as exc:
            self.after(0, lambda: self._handle_scan_result(-1, "", str(exc)))

    def _handle_scan_result(self, return_code: int, stdout: str, stderr: str) -> None:
        self.run_button.configure(state=tk.NORMAL)

        final_report = OUTPUT_DIR / "final_report.json"
        if return_code == 0 and final_report.exists():
            try:
                data = json.loads(final_report.read_text(encoding="utf-8"))
                self._render_result(data)
                self.status_var.set("Escaneo finalizado correctamente")
                return
            except Exception as exc:
                self.status_var.set(f"Escaneo finalizado con error de lectura: {exc}")

        msg = "No se pudo completar el escaneo.\n\n"
        if stdout:
            msg += f"STDOUT:\n{stdout}\n"
        if stderr:
            msg += f"STDERR:\n{stderr}"
        self._set_summary_text(msg)
        self._set_infra_text(msg)
        self._set_output_text(msg)
        self.status_var.set("Escaneo finalizado con errores")

    def _render_result(self, data: dict) -> None:
        ip = self._csv_list(data.get("ip_address") or [])
        frameworks = self._csv_list(data.get("frameworks") or [])
        services = self._csv_list(data.get("running_services") or [])
        languages = self._csv_list(data.get("detected_languages") or [])
        technologies = self._csv_list(data.get("web_technologies") or [])
        libs = self._csv_list(data.get("visible_libraries") or [])
        db_hints = self._csv_list(data.get("database_hints") or [])
        cms = self._csv_list((data.get("cms") or {}).get("cms", [])) if isinstance(data.get("cms"), dict) else "N/A"
        cms = cms or "N/A"
        apis_count = len(data.get("apis") or [])
        subdomains_count = len(data.get("subdomains") or [])

        host = data.get("hosting_provider") or {}
        provider = self._csv_list([host.get("asn_description"), host.get("network_name"), host.get("country")])
        os_versions = self._csv_list(data.get("operating_system_and_versions") or [])

        server_raw = data.get("web_server_and_versions") or "N/A"
        server_explain = self._explain_server_signature(server_raw)

        self.info_vars["domain"].set(data.get("domain") or "N/A")
        self.info_vars["ip"].set(ip or "N/A")
        self.info_vars["server"].set(server_raw + " | " + server_explain)
        self.info_vars["provider"].set(provider or "N/A")
        self.info_vars["os_versions"].set(os_versions or "N/A")
        self.info_vars["languages"].set(languages or "N/A")
        self.info_vars["tech"].set(technologies or "N/A")
        self.info_vars["frameworks"].set(frameworks or "N/A")
        self.info_vars["cms"].set(cms)
        self.info_vars["libs"].set(libs or "N/A")
        waf = self._csv_list(data.get("waf_detection") or [])
        cdn = self._csv_list(data.get("cdn_detection") or [])
        js_fw = self._csv_list(data.get("javascript_frameworks") or [])
        db_label = db_hints or "N/A"
        if waf:
            db_label += f" | WAF: {waf}"
        if cdn:
            db_label += f" | CDN: {cdn}"
        if js_fw:
            db_label += f" | JS FW: {js_fw}"
        self.info_vars["db"].set(db_label)
        self.info_vars["services"].set(services or "N/A")

        summary = (
            "== Cobertura Solicitada ==\n"
            f"1) Direccion IP del dominio: {ip or 'N/A'}\n"
            f"2) Servidor web y versiones: {server_raw}\n"
            f"   Interpretacion: {server_explain}\n"
            f"3) Hosting / proveedor: {provider or 'N/A'}\n"
            f"4) Sistema operativo y versiones: {os_versions or 'N/A'}\n"
            f"5) Lenguajes: {languages or 'N/A'}\n"
            f"6) Tecnologias web: {technologies or 'N/A'}\n"
            f"7) Frameworks: {frameworks or 'N/A'}\n"
            f"8) CMS: {cms}\n"
            f"9) Librerias visibles: {libs or 'N/A'}\n"
            f"10) Puertos abiertos y servicios: {len(data.get('open_ports_and_services') or [])} hallazgos\n"
            f"11) Servicios corriendo: {services or 'N/A'}\n"
            f"12) Base de datos detectable: {db_hints or 'N/A'}\n"
            f"13) WAF detectado: {waf or 'N/A'}\n"
            f"14) CDN detectado: {cdn or 'N/A'}\n"
            f"15) JavaScript frameworks: {js_fw or 'N/A'}\n"
            f"16) APIs detectadas: {apis_count}\n"
            f"17) Paneles administrativos: {len(data.get('admin_panels') or [])}\n"
            f"18) Directorios ocultos: {len(data.get('hidden_directories') or [])}\n"
            f"19) Endpoints: {len(data.get('endpoints') or [])}\n"
            f"20) Rutas sensibles: {len(data.get('sensitive_routes') or [])}\n"
            f"21) Configuraciones headers/SSL-TLS: ver pestana Infraestructura\n"
            f"22) Info de servicio (versiones/mensajes): {len(data.get('service_banners') or [])} banners\n"
            f"23) Versiones de software: {self._csv_list(data.get('operating_system_and_versions') or []) or 'N/A'}\n"
            "24) Mapa de infraestructura: ver pestana Infraestructura\n"
            f"25) Rutas ocultas + subdominios: {len(data.get('hidden_paths_common') or [])} rutas, {subdomains_count} subdominios\n\n"
            f"Salida JSON: {OUTPUT_DIR / 'final_report.json'}\n"
            f"Salida CSV: {OUTPUT_DIR / 'final_report.csv'}\n"
            f"Salida HTML: {OUTPUT_DIR / 'final_report.html'}"
        )

        self._fill_ports_tree(data)
        self._fill_routes_tree(data)
        self._fill_apis_tree(data)
        self._fill_modules_tree(data)
        self._fill_infra_text(data)
        self._set_summary_text(summary)
        self._set_output_text(json.dumps(data, indent=2, ensure_ascii=False))

    def _fill_ports_tree(self, data: dict) -> None:
        self._clear_tree(self.ports_tree)
        for item in data.get("open_ports_and_services") or []:
            self.ports_tree.insert(
                "",
                tk.END,
                values=(
                    item.get("port", "N/A"),
                    item.get("state", "N/A"),
                    item.get("service_guess", "N/A"),
                    item.get("banner", ""),
                ),
            )

    def _fill_routes_tree(self, data: dict) -> None:
        self._clear_tree(self.routes_tree)

        def add_rows(rows: list, default_category: str) -> None:
            for row in rows or []:
                self.routes_tree.insert(
                    "",
                    tk.END,
                    values=(
                        row.get("path", "N/A"),
                        row.get("status_code", "N/A"),
                        row.get("category", default_category),
                    ),
                )

        add_rows(data.get("hidden_paths_common") or [], "general")
        add_rows(data.get("admin_panels") or [], "admin_panel")
        add_rows(data.get("sensitive_routes") or [], "sensitive")
        add_rows(data.get("hidden_directories") or [], "hidden_dir")

    def _fill_apis_tree(self, data: dict) -> None:
        self._clear_tree(self.apis_tree)
        for api in data.get("apis") or []:
            self.apis_tree.insert("", tk.END, values=("API", api))
        for ep in data.get("endpoints") or []:
            self.apis_tree.insert("", tk.END, values=("Endpoint", ep))

    def _fill_modules_tree(self, data: dict) -> None:
        self._clear_tree(self.modules_tree)
        for m in data.get("module_execution") or []:
            detail = m.get("stderr") or m.get("stdout") or ""
            if len(detail) > 240:
                detail = detail[:240] + "..."
            self.modules_tree.insert(
                "",
                tk.END,
                values=(
                    m.get("label", "N/A"),
                    "OK" if m.get("ok") else "FAIL",
                    m.get("attempts", 0),
                    m.get("returncode", "N/A"),
                    detail.replace("\n", " | "),
                ),
            )

    def _fill_infra_text(self, data: dict) -> None:
        srv = data.get("server_info") or {}
        headers = srv.get("headers") or {}
        ssl_tls = srv.get("ssl_tls") or []
        banners = srv.get("banners") or []
        infra_map = data.get("infrastructure_map") or {}
        subdomains = data.get("subdomains") or []

        lines = [
            "== Configuracion y Huella de Infraestructura ==",
            f"Servidor web: {data.get('web_server_and_versions') or 'N/A'}",
            f"Banners/Versiones software: {self._csv_list(banners) or 'N/A'}",
            f"SSL/TLS: {self._csv_list(ssl_tls) or 'N/A'}",
            "",
            "Headers:",
        ]
        for key, value in headers.items():
            lines.append(f"- {key}: {value}")

        lines.extend(
            [
                "",
                "Mapa de infraestructura:",
                json.dumps(infra_map, indent=2, ensure_ascii=False),
                "",
                f"Subdominios asociados ({len(subdomains)}):",
            ]
        )
        for sub in subdomains[:120]:
            lines.append(f"- {sub}")

        self._set_infra_text("\n".join(lines))

    @staticmethod
    def _clear_tree(tree: ttk.Treeview) -> None:
        for item in tree.get_children():
            tree.delete(item)

    @staticmethod
    def _csv_list(values: list) -> str:
        out = []
        for v in values:
            if isinstance(v, dict):
                if "port" in v and "service_guess" in v:
                    out.append(f"{v.get('service_guess')}:{v.get('port')}")
                elif "banner" in v and "service_guess" in v:
                    out.append(f"{v.get('service_guess')} -> {v.get('banner')}")
                else:
                    out.append(json.dumps(v, ensure_ascii=False))
            elif v is not None:
                out.append(str(v))
        return ", ".join(out)

    @staticmethod
    def _explain_server_signature(value: str) -> str:
        v = (value or "").strip().lower()
        if not v or v == "n/a":
            return "Sin cabecera Server util"
        if "nginx" in v:
            return "Nginx (servidor/proxy HTTP)"
        if "apache" in v:
            return "Apache HTTP Server"
        if "iis" in v:
            return "Microsoft IIS"
        if "openresty" in v:
            return "OpenResty (Nginx + Lua)"
        if "caddy" in v:
            return "Caddy Web Server"
        if "cloudflare" in v:
            return "Cloudflare edge/proxy"
        if v == "cw" or " cw" in v:
            return "CW: probable CloudWAF/WAF propietario (firma abreviada)"
        return "Firma de servidor no estandar (requiere correlacion adicional)"

    @staticmethod
    def _module_ok(data: dict, label: str) -> str:
        for item in data.get("module_execution", []) or []:
            if item.get("label") == label:
                return "OK" if item.get("ok") else "FAIL"
        return "N/A"

    def _set_summary_text(self, value: str) -> None:
        self.summary_text.configure(state=tk.NORMAL)
        self.summary_text.delete("1.0", tk.END)
        self.summary_text.insert("1.0", value)
        self.summary_text.configure(state=tk.DISABLED)

    def _set_infra_text(self, value: str) -> None:
        self.infra_text.configure(state=tk.NORMAL)
        self.infra_text.delete("1.0", tk.END)
        self.infra_text.insert("1.0", value)
        self.infra_text.configure(state=tk.DISABLED)

    def _set_output_text(self, value: str) -> None:
        self.output_text.delete("1.0", tk.END)
        self.output_text.insert("1.0", value)

    def _open_json_output(self) -> None:
        target = OUTPUT_DIR / "final_report.json"
        if not target.exists():
            messagebox.showinfo("Sin salida", "Aun no existe final_report.json")
            return
        self._open_path(target)

    def _open_output_folder(self) -> None:
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        self._open_path(OUTPUT_DIR)

    def _open_path(self, path: Path) -> None:
        if sys.platform.startswith("win"):
            try:
                os.startfile(str(path))
                return
            except Exception as exc:
                messagebox.showerror("Error", f"No se pudo abrir ruta: {exc}")
                return
        elif sys.platform == "darwin":
            os_cmd = ["open", str(path)]
        else:
            os_cmd = ["xdg-open", str(path)]
        try:
            subprocess.Popen(os_cmd)
        except Exception as exc:
            messagebox.showerror("Error", f"No se pudo abrir ruta: {exc}")

    @staticmethod
    def _no_window_flag() -> int:
        if sys.platform.startswith("win"):
            return getattr(subprocess, "CREATE_NO_WINDOW", 0)
        return 0


def hide_console_window_on_windows() -> None:
    if not sys.platform.startswith("win"):
        return
    try:
        hwnd = ctypes.windll.kernel32.GetConsoleWindow()
        if hwnd:
            ctypes.windll.user32.ShowWindow(hwnd, 0)
    except Exception:
        # Si falla, no se detiene la GUI.
        pass


def relaunch_with_pythonw_if_needed() -> None:
    if not sys.platform.startswith("win"):
        return
    if os.environ.get("NETSTRIKER_GUI_RELAUNCHED") == "1":
        return
    exe_name = Path(sys.executable).name.lower()
    if exe_name == "pythonw.exe":
        return
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    if not pythonw.exists():
        return
    env = dict(os.environ)
    env["NETSTRIKER_GUI_RELAUNCHED"] = "1"
    try:
        subprocess.Popen([str(pythonw), __file__], env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        raise SystemExit(0)
    except Exception:
        # fallback: continuar en proceso actual y ocultar consola.
        return


if __name__ == "__main__":
    relaunch_with_pythonw_if_needed()
    hide_console_window_on_windows()
    app = ScannerGUI()
    app.mainloop()
