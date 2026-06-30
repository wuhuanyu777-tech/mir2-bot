"""笑傲江湖 辅助工具 v8.0
坐标记录 + 路径播放 + 实时状态面板 + 自动搜索坐标
吴桓宇 专用  微信号 Air2022222
"""
import ctypes, struct, time, threading, os, sys, traceback, configparser, math, random
from ctypes import wintypes
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

EXE_DIR = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, 'frozen', False) else __file__))
CONFIG_FILE = os.path.join(EXE_DIR, "settings.ini")

# ---- 读取/保存配置 ----
def load_config():
    cfg = {"addr": "0x0F0B387C", "hp_addr": "0x00000000"}
    try:
        cp = configparser.ConfigParser()
        cp.read(CONFIG_FILE, encoding="utf-8")
        if "Memory" in cp:
            if "CoordAddr" in cp["Memory"]:
                cfg["addr"] = cp["Memory"]["CoordAddr"]
            if "HpAddr" in cp["Memory"]:
                cfg["hp_addr"] = cp["Memory"]["HpAddr"]
    except:
        pass
    return cfg

def save_config(addr, hp_addr=None):
    try:
        # 先读取现有配置，避免覆盖已有字段
        cp = configparser.ConfigParser()
        cp.read(CONFIG_FILE, encoding="utf-8")
        if "Memory" not in cp:
            cp["Memory"] = {}
        if addr:
            cp["Memory"]["CoordAddr"] = addr
        if hp_addr:
            cp["Memory"]["HpAddr"] = hp_addr
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            cp.write(f)
    except:
        pass

# ---- 全局 ----
user32 = ctypes.windll.user32; kernel32 = ctypes.windll.kernel32
WINDOW_TITLE = "笑傲江湖"
WM_RBUTTONDOWN = 0x0204; WM_RBUTTONUP = 0x0205; MK_RBUTTON = 0x0002
WM_KEYDOWN = 0x0100; WM_KEYUP = 0x0101

DIRS = {"上":(0,-250),"下":(0,150),"左":(-250,0),"右":(250,0),
        "左上":(-200,-200),"右上":(200,-200),"左下":(-200,200),"右下":(200,200)}
UNSTUCK = ["下","左","右","上","左下","右下","左上","右上"]

def MAKELPARAM(x,y): return (y<<16)|(x&0xFFFF)

# ---- 内存扫描（自动找地址） ----
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
MEM_MAPPED = 0x40000
PAGE_READABLE = 0x02 | 0x04 | 0x10 | 0x20 | 0x40 | 0x80  # READONLY|READWRITE|EXECUTE_READ|EXECUTE_READWRITE|WRITECOPY|EXECUTE_WRITECOPY

class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("PartitionId", wintypes.WORD),  # Win10 1803+ 新增
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]

class MODULEENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("th32ModuleID", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("GlblcntUsage", wintypes.DWORD),
        ("ProccntUsage", wintypes.DWORD),
        ("modBaseAddr", ctypes.c_void_p),
        ("modBaseSize", wintypes.DWORD),
        ("hModule", wintypes.HANDLE),
        ("szModule", ctypes.c_wchar * 256),
        ("szExePath", ctypes.c_wchar * 260),
    ]

VirtualQueryEx = kernel32.VirtualQueryEx
VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
VirtualQueryEx.restype = ctypes.c_size_t

# NtReadVirtualMemory — 绕过 anti-cheat hook，CE 就是用这招
ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
NtReadVirtualMemory = ntdll.NtReadVirtualMemory
NtReadVirtualMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
NtReadVirtualMemory.restype = wintypes.DWORD  # NTSTATUS

# 获取目标进程主模块基址+大小（坐标通常在主模块的数据段）
def get_main_module_range(pid):
    TH32CS_SNAPMODULE = 0x00000008
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid)
    if snapshot == -1:
        return 0, 0
    try:
        me = MODULEENTRY32W()
        me.dwSize = ctypes.sizeof(MODULEENTRY32W)
        if kernel32.Module32FirstW(snapshot, ctypes.byref(me)):
            base = ctypes.c_size_t(me.modBaseAddr).value
            size = me.modBaseSize
            return base, size
        return 0, 0
    finally:
        kernel32.CloseHandle(snapshot)

# 坐标常见范围（地图坐标不会超过这些值）
COORD_MIN = 0
COORD_MAX = 50000

def find_window():
    EPC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    results = []
    def ep(h,l):
        if user32.IsWindowVisible(h):
            b = ctypes.create_unicode_buffer(user32.GetWindowTextLengthW(h)+1)
            user32.GetWindowTextW(h,b,len(b))
            if b.value == WINDOW_TITLE:
                rr = wintypes.RECT(); user32.GetWindowRect(h,ctypes.byref(rr))
                results.append({"hwnd":h,"rect":(rr.left,rr.top,rr.right,rr.bottom)})
        return True
    user32.EnumWindows(EPC(ep),0); return results[0] if results else None

def read_xy(hP, addr):
    b=ctypes.create_string_buffer(8); br=ctypes.c_size_t()
    ok = kernel32.ReadProcessMemory(hP,ctypes.c_void_p(addr),b,8,ctypes.byref(br))
    if ok and br.value>=4:
        return struct.unpack("<II",b.raw[:8])
    return None

def click_at(hwnd,sx,sy):
    """PostMessage 右键点击 → 窗口最小化也能走"""
    pt=wintypes.POINT(sx,sy)
    user32.ScreenToClient(hwnd,ctypes.byref(pt))
    lparam=(pt.y<<16)|(pt.x&0xFFFF)
    user32.PostMessageW(hwnd,WM_RBUTTONDOWN,MK_RBUTTON,lparam)
    time.sleep(0.03)
    user32.PostMessageW(hwnd,WM_RBUTTONUP,MK_RBUTTON,lparam)

def right_click_at(hwnd,sx,sy):
    """PostMessage 右键点击（同名备用）"""
    pt=wintypes.POINT(sx,sy)
    user32.ScreenToClient(hwnd,ctypes.byref(pt))
    lparam=(pt.y<<16)|(pt.x&0xFFFF)
    user32.PostMessageW(hwnd,WM_RBUTTONDOWN,MK_RBUTTON,lparam)
    time.sleep(0.03)
    user32.PostMessageW(hwnd,WM_RBUTTONUP,MK_RBUTTON,lparam)

def load_waypoints(path):
    points = []
    with open(path,"r",encoding="utf-8") as f:
        for line in f:
            line=line.strip()
            if not line or line.startswith("#"): continue
            parts=line.split()
            if len(parts)>=3:
                try: points.append((int(parts[-2]),int(parts[-1])))
                except: continue
            elif len(parts)==2:
                try: points.append((int(parts[0]),int(parts[1])))
                except: continue
    return points

# ==================== App ====================
class App:
    def __init__(self):
        cfg = load_config()
        self.coord_addr = int(cfg["addr"], 16)

        self.root = tk.Tk()
        self.root.title("笑傲江湖 辅助工具  —  吴桓宇 专用")
        self.root.geometry("720x680"); self.root.resizable(False,False)
        self.root.configure(bg="#f5f0e8")  # 暖米色背景
        self.root.protocol("WM_DELETE_WINDOW",self._on_close)

        # ---- 全局 ttk 样式 ----
        style = ttk.Style()
        style.theme_use("clam")
        # 配色
        BG = "#f5f0e8"       # 暖米色
        FG = "#3a3a3a"       # 深灰
        GREEN = "#2d6a4f"    # 森林绿
        CORAL = "#e76f51"    # 珊瑚红
        GOLD = "#d4a373"     # 暖金
        WHITE = "#ffffff"
        CARD = "#ffffff"     # 卡片白
        BORDER = "#e8e0d4"   # 边框米色
        # 全局
        style.configure(".", background=BG, foreground=FG, font=("微软雅黑",9))
        style.configure("TFrame", background=BG)
        style.configure("TLabel", background=BG, foreground=FG)
        style.configure("TLabelframe", background=BG, foreground=GREEN, font=("微软雅黑",10,"bold"))
        style.configure("TLabelframe.Label", background=BG, foreground=GREEN, font=("微软雅黑",10,"bold"))
        style.configure("TNotebook", background=BG)
        style.configure("TNotebook.Tab", background=CARD, foreground=FG, padding=[12,4], font=("微软雅黑",9))
        style.map("TNotebook.Tab", background=[("selected", GREEN)], foreground=[("selected", WHITE)])
        # 按钮
        style.configure("TButton", background=GREEN, foreground=WHITE, borderwidth=0, focuscolor="none", font=("微软雅黑",9))
        style.map("TButton", background=[("active", "#1b4d38"), ("pressed", "#143b2a")])
        style.configure("Accent.TButton", background=CORAL, foreground=WHITE)
        style.map("Accent.TButton", background=[("active", "#d15a3e"), ("pressed", "#b84a32")])
        # 进度条
        style.configure("Horizontal.TProgressbar", background=GREEN, troughcolor=BORDER, borderwidth=0, thickness=8)
        # 输入框
        style.configure("TEntry", fieldbackground=WHITE, foreground=FG, borderwidth=1)
        style.map("TEntry", fieldbackground=[("focus", WHITE)])
        # Treeview
        style.configure("Treeview", background=WHITE, foreground=FG, fieldbackground=WHITE, borderwidth=0)
        style.map("Treeview", background=[("selected", GREEN)], foreground=[("selected", WHITE)])
        style.configure("Treeview.Heading", background=GREEN, foreground=WHITE, font=("微软雅黑",9,"bold"))
        # 复选框
        style.configure("TCheckbutton", background=BG, foreground=FG)
        style.map("TCheckbutton", background=[("active", BG)])
        self.hP=None; self.hwnd=None; self.cx=self.cy=0
        self.recording=False; self.rec_stop=threading.Event(); self.recorded_points=[]
        self.playing=False; self.play_stop=threading.Event(); self.waypoints=[]
        self.play_paused_loop=0; self.play_paused_idx=0
        self.play_speed = tk.DoubleVar(value=1.0)
        self.loop_once = tk.BooleanVar(value=False)
        # 道士辅助
        self.hp_addr = int(cfg["hp_addr"], 16) if cfg["hp_addr"] != "0x00000000" else 0
        self.healing=False; self.heal_stop=threading.Event(); self.heal_threshold=270
        self.timer_stealthing=False; self.timer_stealth_stop=threading.Event()
        self.smart_stealthing=False; self.smart_stealth_stop=threading.Event()
        self.hp_round1 = []  # 第一轮扫描结果
        self._build_ui(); self._try_connect(); self._poll_pos()

    def _build_ui(self):
        # 顶栏 — 森林绿
        title_frame = tk.Frame(self.root,bg="#2d6a4f",height=44)
        title_frame.pack(fill="x"); title_frame.pack_propagate(False)
        tk.Label(title_frame,text="笑傲江湖 辅助工具",fg="white",bg="#2d6a4f",
                 font=("微软雅黑",14,"bold")).pack(side="left",padx=16)
        tk.Label(title_frame,text="吴桓宇 专用  · 微信 Air2022222",fg="#d4a373",
                 bg="#2d6a4f",font=("微软雅黑",9)).pack(side="right",padx=16)

        # 信息栏 — 暖白
        info_frame = tk.Frame(self.root,bg="#faf7f2",height=34)
        info_frame.pack(fill="x"); info_frame.pack_propagate(False)
        self.lbl_conn = tk.Label(info_frame,text="● 连接中…",bg="#faf7f2",fg="#2d6a4f",font=("微软雅黑",9,"bold"))
        self.lbl_conn.pack(side="left",padx=14)
        self.lbl_coord = tk.Label(info_frame,text="坐标: (---,---)",bg="#faf7f2",
                                  font=("Consolas",11,"bold"),fg="#888")
        self.lbl_coord.pack(side="left",padx=20)

        # 主区域 — 笔记本
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both",expand=True,padx=12,pady=(8,0))
        self._build_log_tab()
        self._build_play_tab()
        self._build_taoist_tab()
        self._build_settings_tab()

        footer = tk.Frame(self.root,bg="#2d6a4f",height=28)
        footer.pack(fill="x",side="bottom"); footer.pack_propagate(False)
        tk.Label(footer,text="吴桓宇 专用  · 微信 Air2022222",fg="#d4a373",
                 bg="#2d6a4f",font=("微软雅黑",8)).pack(pady=2)
        self.lbl_status = tk.Label(self.root,text="就绪",bg="#f5f0e8",fg="#888",
                                   font=("微软雅黑",9),anchor="w")
        self.lbl_status.pack(fill="x",padx=14,pady=(4,8),side="bottom")

    # ==================== TAB1: 坐标记录 ====================
    def _build_log_tab(self):
        tab = ttk.Frame(self.notebook,padding=8)
        self.notebook.add(tab,text="📝 坐标记录")
        frame_file = ttk.LabelFrame(tab,text="保存到",padding=6); frame_file.pack(fill="x",pady=(0,5))
        row = ttk.Frame(frame_file); row.pack(fill="x")
        # 默认保存到 exe 同目录
        default_log = os.path.join(EXE_DIR, "坐标记录.txt")
        self.log_path = tk.StringVar(value=default_log)
        ttk.Entry(row,textvariable=self.log_path,state="readonly").pack(side="left",fill="x",expand=True,padx=(0,5))
        ttk.Button(row,text="另存为…",command=self._choose_log_path,width=10).pack(side="right")
        ttk.Button(row,text="📂 打开",command=self._open_log_file,width=7).pack(side="right",padx=(0,5))
        frame_ctrl = ttk.Frame(tab); frame_ctrl.pack(fill="x",pady=5)
        self.btn_record = ttk.Button(frame_ctrl,text="● 开始记录",command=self._toggle_record,width=15)
        self.btn_record.pack(side="left",padx=(0,10))
        self.lbl_log_count = ttk.Label(frame_ctrl,text="已记录: 0 点",font=("",9,"bold"))
        self.lbl_log_count.pack(side="right")
        frame_list = ttk.LabelFrame(tab,text="记录的坐标",padding=6); frame_list.pack(fill="both",expand=True)
        cols=("#","时间","X","Y"); self.tree_log = ttk.Treeview(frame_list,columns=cols,show="headings",height=12)
        for c in cols: self.tree_log.heading(c,text=c)
        self.tree_log.column("#",width=40,anchor="center"); self.tree_log.column("时间",width=80,anchor="center")
        self.tree_log.column("X",width=100,anchor="center"); self.tree_log.column("Y",width=100,anchor="center")
        vsb=ttk.Scrollbar(frame_list,orient="vertical",command=self.tree_log.yview)
        self.tree_log.configure(yscrollcommand=vsb.set)
        self.tree_log.pack(side="left",fill="both",expand=True); vsb.pack(side="right",fill="y")

    def _toggle_record(self):
        if not self.hP: messagebox.showwarning("未连接","请以管理员运行"); return
        if not self.recording:
            self.recorded_points = []  # 清空旧数据
            self.recording=True; self.rec_stop.clear()
            self.btn_record.configure(text="■ 停止记录")
            threading.Thread(target=self._log_loop,daemon=True).start()
        else:
            # ★ 停止时在主线程直接保存，不依赖后台线程
            self.rec_stop.set()
            self.btn_record.configure(text="● 开始记录")
            self.recording = False
            self._save_now()

    def _save_now(self):
        """直接在调用线程保存（主线程专用）"""
        points = list(self.recorded_points)  # 快照
        p = self.log_path.get()
        try:
            with open(p, "w", encoding="utf-8") as f:
                f.write("# 时间\tX\tY\n")
                for t,x,y in points:
                    f.write(f"{t}\t{x}\t{y}\n")
            self.lbl_status.configure(text=f"✓ 已保存 {len(points)} 点 → {p}")
        except Exception as e:
            import traceback
            err = f"保存失败: {e}\n{traceback.format_exc()}"
            # 同时写调试日志到桌面
            debug_path = os.path.join(os.environ["USERPROFILE"], "Desktop", "辅助工具_保存错误.txt")
            try:
                with open(debug_path, "w", encoding="utf-8") as f:
                    f.write(f"保存路径: {p}\n")
                    f.write(f"点数: {len(points)}\n")
                    f.write(f"用户目录: {os.environ.get('USERPROFILE', 'N/A')}\n")
                    f.write(f"当前目录: {os.getcwd()}\n")
                    f.write(f"异常: {err}\n")
                self.lbl_status.configure(text=f"✗ 保存失败 → 详情见 {debug_path}")
            except:
                self.lbl_status.configure(text=f"✗ {e}")

    def _log_loop(self):
        """后台线程：只负责采集数据，不负责保存"""
        try:
            while not self.rec_stop.is_set():
                xy=read_xy(self.hP, self.coord_addr)
                if xy:
                    t=time.strftime("%H:%M:%S")
                    self.recorded_points.append((t,xy[0],xy[1]))
                    self.root.after(0,self._log_refresh)
                for _ in range(50):
                    if self.rec_stop.is_set(): break
                    time.sleep(0.1)
        finally:
            self.recording = False
            # 后台线程不保存，只用 after 更新按钮状态
            self.root.after(0, lambda: self.btn_record.configure(text="● 开始记录"))

    def _log_refresh(self):
        self.tree_log.delete(*self.tree_log.get_children())
        for i,(t,x,y) in enumerate(self.recorded_points):
            self.tree_log.insert("","end",values=(i+1,t,x,y))
        self.lbl_log_count.configure(text=f"已记录: {len(self.recorded_points)} 点")

    def _choose_log_path(self):
        """选择保存路径（修复了 setattr bug）"""
        p = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("文本文件","*.txt")],
            initialdir=os.path.dirname(self.log_path.get()),
            initialfile=os.path.basename(self.log_path.get()) or "坐标记录.txt")
        if p:
            self.log_path.set(p)

    def _open_log_file(self):
        """用记事本打开已保存的文件"""
        p = self.log_path.get()
        if os.path.exists(p):
            os.startfile(p)
        else:
            messagebox.showinfo("提示", f"文件还不存在，先录一段坐标吧\n{p}")

    # ==================== TAB2: 路径播放 ====================
    def _build_play_tab(self):
        tab = ttk.Frame(self.notebook,padding=8)
        self.notebook.add(tab,text="🎮 路径播放")
        frame_file = ttk.LabelFrame(tab,text="路径文件",padding=6); frame_file.pack(fill="x",pady=(0,5))
        row = ttk.Frame(frame_file); row.pack(fill="x")
        self.play_path = tk.StringVar()
        ttk.Entry(row,textvariable=self.play_path,state="readonly").pack(side="left",fill="x",expand=True,padx=(0,5))
        ttk.Button(row,text="浏览…",command=self._play_browse,width=10).pack(side="right")
        ttk.Button(row,text="重新加载",command=self._play_reload,width=10).pack(side="right",padx=(0,5))
        frame_status = ttk.LabelFrame(tab,text="运行状态",padding=8)
        frame_status.pack(fill="x",pady=5)
        row1 = ttk.Frame(frame_status); row1.pack(fill="x",pady=2)
        tk.Label(row1,text="循环:",font=("微软雅黑",10,"bold"),width=8,anchor="w").pack(side="left")
        self.lbl_play_loop = tk.Label(row1,text="0",font=("Consolas",14,"bold"),fg="#333")
        self.lbl_play_loop.pack(side="left",padx=(0,30))
        tk.Label(row1,text="进度:",font=("微软雅黑",10,"bold"),width=8,anchor="w").pack(side="left")
        self.lbl_play_step = tk.Label(row1,text="0 / 0",font=("Consolas",14,"bold"),fg="#333")
        self.lbl_play_step.pack(side="left")
        row2 = ttk.Frame(frame_status); row2.pack(fill="x",pady=2)
        tk.Label(row2,text="📍 当前:",font=("微软雅黑",10,"bold"),width=8,anchor="w").pack(side="left")
        self.lbl_play_cur = tk.Label(row2,text="(---, ---)",font=("Consolas",13,"bold"),fg="#2e7d32")
        self.lbl_play_cur.pack(side="left",padx=(0,30))
        tk.Label(row2,text="🎯 目标:",font=("微软雅黑",10,"bold"),width=8,anchor="w").pack(side="left")
        self.lbl_play_tgt = tk.Label(row2,text="(---, ---)",font=("Consolas",13,"bold"),fg="#c62828")
        self.lbl_play_tgt.pack(side="left")
        row3 = ttk.Frame(frame_status); row3.pack(fill="x",pady=2)
        tk.Label(row3,text="距离:",font=("微软雅黑",10,"bold"),width=8,anchor="w").pack(side="left")
        self.lbl_play_dist = tk.Label(row3,text="---",font=("Consolas",12),fg="#555")
        self.lbl_play_dist.pack(side="left",padx=(0,30))
        tk.Label(row3,text="方向:",font=("微软雅黑",10,"bold"),width=8,anchor="w").pack(side="left")
        self.lbl_play_dir = tk.Label(row3,text="---",font=("Consolas",12),fg="#555")
        self.lbl_play_dir.pack(side="left",padx=(0,30))
        tk.Label(row3,text="状态:",font=("微软雅黑",10,"bold"),width=8,anchor="w").pack(side="left")
        self.lbl_play_state = tk.Label(row3,text="就绪",font=("Consolas",11,"bold"),fg="#888")
        self.lbl_play_state.pack(side="left")
        row4 = ttk.Frame(frame_status); row4.pack(fill="x",pady=2)
        tk.Label(row4,text="速度:",font=("微软雅黑",10,"bold"),width=8,anchor="w").pack(side="left")
        scl = ttk.Scale(row4,from_=0.1,to=1.0,variable=self.play_speed,orient="horizontal",
                        command=lambda v: self.lbl_speed_val.configure(text=f"{float(v):.1f}"))
        scl.pack(side="left",fill="x",expand=True,padx=(0,8))
        self.lbl_speed_val = tk.Label(row4,text="1.0",font=("Consolas",11,"bold"),fg="#555",width=4)
        self.lbl_speed_val.pack(side="left")
        row5 = ttk.Frame(frame_status); row5.pack(fill="x",pady=(2,0))
        self.play_progress = ttk.Progressbar(row5,orient="horizontal",length=0,mode="determinate")
        self.play_progress.pack(fill="x")
        frame_ctrl = ttk.Frame(tab); frame_ctrl.pack(fill="x",pady=5)
        self.btn_play = ttk.Button(frame_ctrl,text="▶ 开始跑",command=self._toggle_play,width=12)
        self.btn_play.pack(side="left",padx=(0,5))
        self.btn_restart = ttk.Button(frame_ctrl,text="⏮ 从头",command=self._restart_play,width=8,state="disabled")
        self.btn_restart.pack(side="left",padx=(0,5))
        self.btn_selstart = ttk.Button(frame_ctrl,text="🔽 选中开始",command=self._play_sel_start,width=12)
        self.btn_selstart.pack(side="left",padx=(0,5))
        ttk.Checkbutton(frame_ctrl,text="单次循环",variable=self.loop_once).pack(side="left",padx=(0,10))
        self.lbl_play_file_info = ttk.Label(frame_ctrl,text="文件: (未选择)")
        self.lbl_play_file_info.pack(side="left",padx=(10,0))
        frame_edit = ttk.Frame(tab); frame_edit.pack(fill="x",pady=(0,3))
        self.btn_add_pt = ttk.Button(frame_edit,text="➕ 添加当前坐标",command=self._play_add_point,width=16)
        self.btn_add_pt.pack(side="left",padx=(0,5))
        self.btn_del_pt = ttk.Button(frame_edit,text="➖ 删除选中",command=self._play_del_point,width=12)
        self.btn_del_pt.pack(side="left")
        tk.Label(frame_edit,text="（暂停时可编辑）",font=("",8),fg="#aaa").pack(side="left",padx=(8,0))
        frame_list = ttk.LabelFrame(tab,text="路径坐标预览",padding=6); frame_list.pack(fill="both",expand=True)
        self.play_listbox = tk.Listbox(frame_list,font=("Consolas",9),height=7)
        vsb=ttk.Scrollbar(frame_list,orient="vertical",command=self.play_listbox.yview)
        self.play_listbox.configure(yscrollcommand=vsb.set)
        self.play_listbox.pack(side="left",fill="both",expand=True); vsb.pack(side="right",fill="y")

    def _play_browse(self):
        p=filedialog.askopenfilename(filetypes=[("文本文件","*.txt")],initialdir=EXE_DIR)
        if p: self.play_path.set(p); self._play_reload()

    def _play_reload(self):
        p=self.play_path.get()
        if not p: return
        try:
            pts=load_waypoints(p)
            if not pts: messagebox.showerror("错误","文件中没有有效的坐标"); return
            self.waypoints=pts
            self.lbl_play_file_info.configure(text=f"文件: {os.path.basename(p)}  ({len(pts)} 步)")
            self.play_listbox.delete(0,"end")
            for i,(x,y) in enumerate(pts): self.play_listbox.insert("end",f"  {i+1:3d}. ({x:5d},{y:5d})")
            self.play_progress.configure(value=0)
        except Exception as e: messagebox.showerror("错误",str(e))

    def _play_reload_listbox(self):
        self.play_listbox.delete(0,"end")
        for i,(x,y) in enumerate(self.waypoints):
            self.play_listbox.insert("end",f"  {i+1:3d}. ({x:5d},{y:5d})")
        self.lbl_play_file_info.configure(text=f"文件: {os.path.basename(self.play_path.get())}  ({len(self.waypoints)} 步)")
        self.play_listbox.see(self.play_paused_idx)

    def _play_add_point(self):
        if self.playing or not self.hP: return
        xy=read_xy(self.hP, self.coord_addr)
        if not xy: messagebox.showwarning("提示","读不到坐标"); return
        idx = self.play_paused_idx + 1
        self.waypoints.insert(idx, (xy[0], xy[1]))
        self._play_reload_listbox()
        self.play_listbox.selection_set(idx); self.play_listbox.see(idx)

    def _play_del_point(self):
        if self.playing: return
        sel=self.play_listbox.curselection()
        if not sel: return
        idx=sel[0]
        self.waypoints.pop(idx)
        self._play_reload_listbox()

    def _play_sel_start(self):
        if self.playing: self.play_stop.set()
        sel=self.play_listbox.curselection()
        if not sel: return
        self.play_paused_idx=sel[0]; self.play_paused_loop=0
        self._toggle_play()

    def _toggle_play(self):
        if self.playing:
            self.play_stop.set()
            self.btn_play.configure(text="▶ 继续")
            self.btn_restart.configure(state="normal")
            self.lbl_play_state.configure(text="⏸ 已暂停",fg="#ff8f00")
            return
        if not self.waypoints: messagebox.showwarning("提示","请先选择路径文件"); return
        if not self.hP: self._try_connect()
        if not self.hP: messagebox.showerror("连接失败","请以管理员运行"); return
        info=find_window()
        if info: r=info["rect"]; self.cx=(r[0]+r[2])//2; self.cy=(r[1]+r[3])//2; self.win_w=r[2]-r[0]; self.win_h=r[3]-r[1]
        self.playing=True; self.play_stop.clear(); self.btn_play.configure(text="■ 暂停")
        self.btn_restart.configure(state="disabled")
        self.lbl_play_state.configure(text="运行中…",fg="#c62828")
        threading.Thread(target=self._play_loop,daemon=True).start()

    def _restart_play(self):
        self.play_paused_loop=0; self.play_paused_idx=0
        self.btn_play.configure(text="▶ 开始跑")
        self.btn_restart.configure(state="disabled")
        self.lbl_play_state.configure(text="已重置",fg="#888")
        self.lbl_status.configure(text="已重置，将从第1个坐标开始")
        self.play_progress.configure(value=0)

    def _update_play_ui(self, loop, step, total, cur_x, cur_y, tgt_x, tgt_y, state_text, state_color="#333"):
        self.lbl_play_loop.configure(text=str(loop))
        self.lbl_play_step.configure(text=f"{step} / {total}")
        self.lbl_play_cur.configure(text=f"({cur_x}, {cur_y})")
        self.lbl_play_tgt.configure(text=f"({tgt_x}, {tgt_y})")
        dx = tgt_x - cur_x; dy = tgt_y - cur_y
        dist = (dx*dx + dy*dy) ** 0.5
        self.lbl_play_dist.configure(text=f"{dist:.0f}px  (Δ{dx:+d}, Δ{dy:+d})")
        if dx==0 and dy==0:
            dir_text = "已到达"
        else:
            h = "→" if dx > 0 else "←" if dx < 0 else ""
            v = "↓" if dy > 0 else "↑" if dy < 0 else ""
            dir_text = f"{v}{h}"
            if abs(dx) > abs(dy) * 1.5:
                dir_text = "→" if dx>0 else "←"
            elif abs(dy) > abs(dx) * 1.5:
                dir_text = "↓" if dy>0 else "↑"
        self.lbl_play_dir.configure(text=dir_text)
        self.lbl_play_state.configure(text=state_text, fg=state_color)
        self.play_progress.configure(value=step, maximum=total)
        self.play_listbox.selection_clear(0,"end"); self.play_listbox.selection_set(step-1); self.play_listbox.see(step-1)

    def _play_loop(self):
        spd = max(self.play_speed.get(), 0.1)
        loop = self.play_paused_loop
        start_idx = self.play_paused_idx
        try:
            while not self.play_stop.is_set():
                loop += 1
                self.play_paused_loop = loop
                total = len(self.waypoints)
                self.root.after(0, lambda: self._update_play_ui(
                    loop, start_idx+1, total,
                    self.waypoints[start_idx][0], self.waypoints[start_idx][1],
                    self.waypoints[start_idx][0], self.waypoints[start_idx][1],
                    f"▶ 第 {loop} 轮 开始 (从第{start_idx+1}步)", "#1565c0"))
                for idx in range(start_idx, total):
                    if self.play_stop.is_set():
                        self.play_paused_idx = idx
                        return
                    self.play_paused_idx = idx
                    tx,ty = self.waypoints[idx]
                    stuck=0; prev=(0,0)
                    _step = 0
                    while _step < 3600:
                        step = _step
                        _step += 1
                        if self.play_stop.is_set():
                            self.play_paused_idx = idx
                            return
                        xy=read_xy(self.hP, self.coord_addr)
                        if not xy: time.sleep(0.3/spd); continue
                        gx,gy=xy
                        self.root.after(0, lambda i=idx+1,t=total,gx=gx,gy=gy,tx=tx,ty=ty,st=step:
                            self._update_play_ui(loop,i,t,gx,gy,tx,ty,
                                f"⏳ 第{st+1}步", "#e65100"))
                        dx,dy=tx-gx,ty-gy
                        if abs(dx) <= 2 and abs(dy) <= 2:
                            self.root.after(0, lambda i=idx+1,t=total,gx=gx,gy=gy:
                                self._update_play_ui(loop,i,t,gx,gy,gx,gy,"✓ 到达","#2e7d32"))
                            break
                        if abs(gx-prev[0]) <= 3 and abs(gy-prev[1]) <= 3: stuck+=1
                        else: stuck=0
                        prev=(gx,gy)
                        if stuck>=3:
                            # 防卡死：多轮尝试，永不跳过坐标
                            for rnd in range(3):
                                self.root.after(0, lambda r=rnd: self.lbl_play_state.configure(
                                    text=f"⚠ 防卡 第{r+1}轮…", fg="#d32f2f"))
                                if self.play_stop.is_set():
                                    self.play_paused_idx = idx
                                    return
                                for td in UNSTUCK:
                                    if self.play_stop.is_set():
                                        self.play_paused_idx = idx
                                        return
                                    sdx,sdy=DIRS[td]
                                    sdx=sdx*3//2; sdy=sdy*3//2  # ponytail: 防卡用更大偏移
                                    clicks = 3 if rnd >= 1 else 1  # 第二轮起多点几次
                                    for _ in range(clicks):
                                        click_at(self.hwnd,self.cx+sdx,self.cy+sdy)
                                        time.sleep(0.15/spd)
                                    time.sleep(0.5/spd)
                                    nxy=read_xy(self.hP, self.coord_addr)
                                    if nxy and (nxy[0],nxy[1])!=(gx,gy):
                                        stuck=0; break
                                else:
                                    continue  # 本轮没挣脱，继续下一轮
                                break  # 挣脱成功
                            else:
                                # 3 轮普通挣脱均失败 → 大范围随机点击破卡点
                                self.root.after(0, lambda: self.lbl_play_state.configure(
                                    text="⚠ 大范围摆脱…", fg="#d32f2f"))
                                for _ in range(5):
                                    if self.play_stop.is_set():
                                        self.play_paused_idx = idx
                                        return
                                    rx=self.cx+random.randint(-max(self.win_w,600)//2, max(self.win_w,600)//2)
                                    ry=self.cy+random.randint(-max(self.win_h,400)//2, max(self.win_h,400)//2)
                                    click_at(self.hwnd,rx,ry); time.sleep(0.5/spd)
                                    nxy=read_xy(self.hP, self.coord_addr)
                                    if nxy and (nxy[0],nxy[1])!=(gx,gy):
                                        stuck=0; break
                                if stuck>=3:
                                    self.root.after(0, lambda: self.lbl_play_state.configure(
                                        text="⚠ 仍卡住 等待3秒重试", fg="#d32f2f"))
                                    time.sleep(3/spd)
                                    _step = max(0, _step - 2)  # 步数回退，继续尝试
                            continue
                        ndx=1 if dx>0 else -1 if dx<0 else 0
                        ndy=1 if dy>0 else -1 if dy<0 else 0
                        key={(1,0):"右",(-1,0):"左",(0,1):"下",(0,-1):"上",
                             (1,-1):"右上",(1,1):"右下",(-1,-1):"左上",(-1,1):"左下"}.get((ndx,ndy))
                        if not key: break
                        sdx,sdy=DIRS[key]
                        click_at(self.hwnd,self.cx+sdx,self.cy+sdy); time.sleep(0.3/spd)
                        if step % 3 == 0 and self.play_stop.is_set(): return
                        time.sleep(0.3/spd)
                        for _ in range(12):
                            if self.play_stop.is_set():
                                self.play_paused_idx = idx
                                return
                            x1,y1=read_xy(self.hP, self.coord_addr); time.sleep(0.25/spd)
                            x2,y2=read_xy(self.hP, self.coord_addr)
                            if x1 and x2 and x1==x2 and y1==y2: break
                if self.loop_once.get(): break
                start_idx = 0
                self.play_paused_idx = 0
                if not self.play_stop.is_set():
                    self.root.after(0, lambda l=loop: self.lbl_status.configure(text=f"↻ 第{l}轮 完成"))
        except Exception as e:
            self.root.after(0,lambda: self.lbl_play_state.configure(text=f"✗ 异常",fg="#d32f2f"))
            self.root.after(0,lambda: self.lbl_status.configure(text=f"✗ {e}"))
        finally:
            self.playing=False; self.root.after(0,self._play_stopped)

    def _play_stopped(self):
        self.lbl_play_state.configure(text="已停止",fg="#888")
        self.play_progress.configure(value=0)

    # ==================== TAB3: 道士辅助 ====================
    VK_F1 = 0x70
    VK_F4 = 0x73

    def _press_key(self, vk):
        """PostMessage 按键 → 最小化也有效"""
        user32.PostMessageW(self.hwnd, WM_KEYDOWN, vk, 0)
        time.sleep(0.05)
        user32.PostMessageW(self.hwnd, WM_KEYUP, vk, 0)

    def read_int32(self, addr):
        """从进程读取 int32 值"""
        if not self.hP or not addr: return None
        buf = ctypes.create_string_buffer(4)
        br = ctypes.c_size_t()
        st = NtReadVirtualMemory(self.hP, ctypes.c_void_p(addr), buf, 4, ctypes.byref(br))
        if st == 0 and br.value >= 4:
            return struct.unpack("<I", buf.raw[:4])[0]
        return None

    def read_byte(self, addr):
        """从进程读取 1 字节"""
        if not self.hP or not addr: return None
        buf = ctypes.create_string_buffer(1)
        br = ctypes.c_size_t()
        st = NtReadVirtualMemory(self.hP, ctypes.c_void_p(addr), buf, 1, ctypes.byref(br))
        if st == 0 and br.value >= 1:
            return buf.raw[0]
        return None

    def _build_taoist_tab(self):
        # 可滚动的道士辅助页
        outer = ttk.Frame(self.notebook)
        self.notebook.add(outer, text="🛡 道士辅助")
        canvas = tk.Canvas(outer, bg="#f5f0e8", highlightthickness=0)
        scrollbar = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview)
        tab = ttk.Frame(canvas)
        tab.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((12, 12), window=tab, anchor="nw", width=660)
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        def _on_mousewheel_taoist(e):
            canvas.yview_scroll(int(-1*(e.delta/120)), "units")
        canvas.bind_all("<MouseWheel>", _on_mousewheel_taoist)
        tab.bind("<Destroy>", lambda e: canvas.unbind_all("<MouseWheel>"))

        # === 血量地址扫描 ===
        frame_scan = ttk.LabelFrame(tab, text="🔍 扫描血量地址（两轮差分法）", padding=10)
        frame_scan.pack(fill="x", pady=(0, 10))

        ttk.Label(frame_scan, text="第一轮：输入当前血量 → 扫内存").pack(anchor="w")
        row1 = ttk.Frame(frame_scan); row1.pack(fill="x", pady=(5, 0))
        ttk.Label(row1, text="血量:").pack(side="left")
        self.hp_val1 = tk.StringVar()
        ttk.Entry(row1, textvariable=self.hp_val1, font=("Consolas", 13), width=10).pack(side="left", padx=(4, 8))
        self.btn_hp_r1 = ttk.Button(row1, text="① 第一轮扫描", command=self._hp_scan_round1, width=16)
        self.btn_hp_r1.pack(side="left", padx=(0, 8))
        self.lbl_hp_r1 = tk.Label(row1, text="", font=("", 9), fg="#888", bg="white")
        self.lbl_hp_r1.pack(side="left")

        self.hp_progress = ttk.Progressbar(frame_scan, orient="horizontal", length=500, mode="determinate")
        self.hp_progress.pack(fill="x", pady=(5, 0))

        ttk.Label(frame_scan, text="第二轮：掉血或加血后，输入新血量 → 对比").pack(anchor="w", pady=(8, 0))
        row2 = ttk.Frame(frame_scan); row2.pack(fill="x", pady=(5, 0))
        ttk.Label(row2, text="新血量:").pack(side="left")
        self.hp_val2 = tk.StringVar()
        ttk.Entry(row2, textvariable=self.hp_val2, font=("Consolas", 13), width=10).pack(side="left", padx=(4, 8))
        self.btn_hp_r2 = ttk.Button(row2, text="② 第二轮扫描", command=self._hp_scan_round2, width=16, state="disabled")
        self.btn_hp_r2.pack(side="left", padx=(0, 8))
        self.lbl_hp_r2 = tk.Label(row2, text="", font=("", 9), fg="#888", bg="white")
        self.lbl_hp_r2.pack(side="left")

        # 结果文本框
        self.txt_hp_result = tk.Text(frame_scan, height=6,
            font=("Consolas", 9), fg="#333", bg="#faf7f2", relief="solid", bd=1,
            padx=8, pady=6, wrap="none", state="disabled")
        vsb_hp = ttk.Scrollbar(frame_scan, orient="vertical", command=self.txt_hp_result.yview)
        self.txt_hp_result.configure(yscrollcommand=vsb_hp.set)
        self.txt_hp_result.pack(fill="x", pady=(8, 0))

        # === 自动施法 ===
        frame_heal = ttk.LabelFrame(tab, text="💚 自动施法", padding=10)
        frame_heal.pack(fill="x", pady=(0, 10))

        row_h = ttk.Frame(frame_heal); row_h.pack(fill="x", pady=(0, 5))
        ttk.Label(row_h, text="血量低于:").pack(side="left")
        self.heal_threshold_var = tk.StringVar(value=str(self.heal_threshold))
        ttk.Entry(row_h, textvariable=self.heal_threshold_var, font=("Consolas", 12), width=6).pack(side="left", padx=(4, 4))
        ttk.Label(row_h, text="时按 F1 治愈术").pack(side="left")

        ttk.Label(row_h, text="当前血量:", font=("", 9)).pack(side="left", padx=(20, 4))
        self.lbl_hp_now = tk.Label(row_h, text="---", font=("Consolas", 13, "bold"), fg="#888")
        self.lbl_hp_now.pack(side="left")

        row_h2 = ttk.Frame(frame_heal); row_h2.pack(fill="x")
        self.btn_heal = ttk.Button(row_h2, text="▶ 开启自动治愈", command=self._toggle_heal, width=18)
        self.btn_heal.pack(side="left", padx=(0, 10))
        self.lbl_heal_status = tk.Label(row_h2, text="⚙ 未设置血量地址", font=("", 9), fg="#888", bg="white")
        self.lbl_heal_status.pack(side="left")

        # 地址信息
        self.lbl_hp_addr_info = tk.Label(frame_heal, text="", font=("", 9), fg="#555", bg="white")
        self.lbl_hp_addr_info.pack(anchor="w", pady=(5, 0))

        # 已有地址显示
        if self.hp_addr:
            self.lbl_hp_addr_info.configure(text=f"当前血量地址: 0x{self.hp_addr:08X}")
            self.lbl_heal_status.configure(text="就绪", fg="#2d6a4f")

        # === 🧠 智能隐身（含手动检测+自动补 F4）===
        frame_smart = ttk.LabelFrame(tab, text="🧠 智能隐身 — 检测标志位 + 隐身消失自动补 F4", padding=10)
        frame_smart.pack(fill="x", pady=(0, 10))

        # 检测区
        row_d = ttk.Frame(frame_smart); row_d.pack(fill="x", pady=(0, 5))
        ttk.Label(row_d, text="检测方式：坐标地址附近找隐身标志位").pack(anchor="w")
        row_d1 = ttk.Frame(frame_smart); row_d1.pack(fill="x")
        self.btn_stealth_scan1 = ttk.Button(row_d1, text="① 记录未隐身状态", command=self._stealth_scan_round1, width=20)
        self.btn_stealth_scan1.pack(side="left", padx=(0, 8))
        self.btn_stealth_scan2 = ttk.Button(row_d1, text="② 记录隐身状态", command=self._stealth_scan_round2, width=18, state="disabled")
        self.btn_stealth_scan2.pack(side="left", padx=(0, 8))
        self.lbl_stealth_scan = tk.Label(row_d1, text="", font=("", 9), fg="#888", bg="white")
        self.lbl_stealth_scan.pack(side="left")
        self.txt_stealth_result = tk.Text(frame_smart, height=4,
            font=("Consolas", 9), fg="#333", bg="#faf7f2", relief="solid", bd=1,
            padx=8, pady=6, wrap="none", state="disabled")
        self.txt_stealth_result.pack(fill="x", pady=(5, 0))

        # 标志位状态 + 启动按钮
        row_act = ttk.Frame(frame_smart); row_act.pack(fill="x", pady=(5, 0))
        self.lbl_stealth_flag_info = tk.Label(row_act, text="🏳 标志位: ❌ 未检测", font=("", 9), fg="#888", bg="white")
        self.lbl_stealth_flag_info.pack(side="left", padx=(0, 10))
        self.btn_smart_stealth = ttk.Button(row_act, text="▶ 开启智能隐身", command=self._toggle_smart_stealth, width=18, state="disabled")
        self.btn_smart_stealth.pack(side="left", padx=(0, 10))
        self.lbl_smart_status = tk.Label(row_act, text="需先检测标志位", font=("", 9), fg="#888", bg="white")
        self.lbl_smart_status.pack(side="left")

        # === 隐身标志变量 ===
        self.stealth_flag_addr = 0
        self.stealth_flag_offset = 0
        self.stealth_flag_value = 0
        frame_timer = ttk.LabelFrame(tab, text="⏱ 定时模式 — 固定间隔按 F4", padding=10)
        frame_timer.pack(fill="x", pady=(0, 10))

        row_t = ttk.Frame(frame_timer); row_t.pack(fill="x", pady=(0, 5))
        ttk.Label(row_t, text="每隔").pack(side="left")
        self.timer_interval_var = tk.StringVar(value="60")
        ttk.Entry(row_t, textvariable=self.timer_interval_var, font=("Consolas", 12), width=5).pack(side="left", padx=(4, 4))
        ttk.Label(row_t, text="秒按一次 F4").pack(side="left")

        row_t2 = ttk.Frame(frame_timer); row_t2.pack(fill="x")
        self.btn_timer_stealth = ttk.Button(row_t2, text="▶ 开启定时隐身", command=self._toggle_timer_stealth, width=18)
        self.btn_timer_stealth.pack(side="left", padx=(0, 10))
        self.lbl_timer_status = tk.Label(row_t2, text="已停止", font=("", 9), fg="#888", bg="white")
        self.lbl_timer_status.pack(side="left")

        # 初始化标志位状态
        self._update_stealth_flag_ui()

    def _hp_show(self, text):
        self.txt_hp_result.configure(state="normal")
        self.txt_hp_result.delete("1.0", "end")
        self.txt_hp_result.insert("1.0", text)
        self.txt_hp_result.see("1.0")
        self.txt_hp_result.configure(state="disabled")

    def _hp_scan_thread(self, target_val):
        """通用单值扫描：扫内存找所有等于 target_val 的 int32"""
        try:
            vb = struct.pack("<I", target_val)
            mbi = MEMORY_BASIC_INFORMATION()
            found = []; cursor = 0
            while cursor < 0x7FFFFFFF:
                ret = VirtualQueryEx(self.hP, ctypes.c_void_p(cursor), ctypes.byref(mbi), ctypes.sizeof(mbi))
                if not ret: break
                base_raw = mbi.BaseAddress
                base = 0 if base_raw is None else int(ctypes.c_size_t(base_raw).value)
                size = int(mbi.RegionSize)
                cursor = base + size
                if mbi.State != MEM_COMMIT: continue
                if not (mbi.Protect & (0x02|0x04|0x20)): continue
                if mbi.Type == MEM_MAPPED: continue
                if size <= 0: continue
                off = 0
                while off < size:
                    chunk = min(0x100000, size - off)
                    try:
                        buf = ctypes.create_string_buffer(chunk)
                        br = ctypes.c_size_t()
                        st = NtReadVirtualMemory(self.hP, ctypes.c_void_p(base+off), buf, chunk, ctypes.byref(br))
                        if st == 0 and br.value >= 4:
                            data = bytes(buf.raw[:br.value])
                            p = 0
                            while True:
                                pos = data.find(vb, p)
                                if pos == -1: break
                                if pos % 4 == 0:
                                    addr = base + off + pos
                                    found.append(addr)
                                p = pos + 1
                    except:
                        pass
                    off += chunk
            return found
        except Exception as e:
            import traceback
            return [f"错误: {e}"]

    def _hp_scan_round1(self):
        """第一轮扫描"""
        try:
            hp1 = int(self.hp_val1.get().strip())
        except ValueError:
            messagebox.showerror("格式错误", "请输入数字血量")
            return
        if not self.hP:
            self._try_connect()
            if not self.hP:
                messagebox.showerror("错误", "请以管理员运行")
                return
        self.btn_hp_r1.configure(state="disabled", text="扫描中…")
        self.hp_progress["value"] = 0
        self.lbl_hp_r1.configure(text="扫描中…", fg="#e65100")
        self._hp_show(f"🔍 第一轮: 搜索 HP={hp1}…")
        self.lbl_status.configure(text=f"血量扫描第一轮: HP={hp1}")

        def _done(result):
            if isinstance(result, list) and result and isinstance(result[0], str):
                self._hp_show(f"错误: {result[0]}")
                self.lbl_hp_r1.configure(text="✗ 出错", fg="red")
                self.btn_hp_r1.configure(state="normal", text="① 第一轮扫描")
                return
            self.hp_round1 = [a for a in result if isinstance(a, int)]
            self._hp_show(f"第一轮完成，找到 {len(self.hp_round1)} 个候选地址\n"
                          f"请掉血或加血后，输入新血量点第二轮扫描")
            self.lbl_hp_r1.configure(text=f"✓ 找到 {len(self.hp_round1)} 个", fg="green")
            self.btn_hp_r1.configure(state="normal", text="① 第一轮扫描")
            self.btn_hp_r2.configure(state="normal")
            self.hp_progress["value"] = 100
            self.lbl_status.configure(text=f"HP扫描: {len(self.hp_round1)} 候选")

        def _run():
            result = self._hp_scan_thread(hp1)
            self.root.after(0, lambda: _done(result))

        threading.Thread(target=_run, daemon=True).start()

    def _hp_scan_round2(self):
        """第二轮扫描：只检查第一轮候选里变成新值的"""
        try:
            hp2 = int(self.hp_val2.get().strip())
        except ValueError:
            messagebox.showerror("格式错误", "请输入数字血量")
            return
        if not self.hp_round1:
            messagebox.showwarning("提示", "请先完成第一轮扫描")
            return

        self.btn_hp_r2.configure(state="disabled", text="比对中…")
        self.lbl_hp_r2.configure(text="比对中…", fg="#e65100")
        self._hp_show(f"🔍 第二轮: 在 {len(self.hp_round1)} 个候选中搜索 HP={hp2}…")

        def _run():
            matched = []
            total = len(self.hp_round1)
            for i, addr in enumerate(self.hp_round1):
                v = self.read_int32(addr)
                if v == hp2:
                    matched.append(addr)
                if i % 1000 == 0:
                    self.root.after(0, lambda i=i, t=total: self.lbl_hp_r2.configure(
                        text=f"比对 {i}/{t}…", fg="#e65100"))
            self.root.after(0, lambda: self._hp_round2_done(matched, hp2))

        threading.Thread(target=_run, daemon=True).start()

    def _hp_round2_done(self, matched, hp2):
        self.btn_hp_r2.configure(state="normal", text="② 第二轮扫描")
        if not matched:
            self._hp_show("❌ 没有地址从第一轮的值变成新值\n"
                          "可能原因：血量不是 int32 存储，或地址不在可扫描范围")
            self.lbl_hp_r2.configure(text="✗ 未匹配", fg="red")
            return
        # 选择第一个匹配的
        best = matched[0]
        self.hp_addr = best
        save_config(None, hp_addr=f"0x{best:08X}")

        lines = [f"✅ 已确定血量地址!"]
        for a in matched[:10]:
            v = self.read_int32(a)
            lines.append(f"  0x{a:08X}  →  {v}")
        if len(matched) > 10:
            lines.append(f"  …还有 {len(matched)-10} 个匹配")
        lines.append(f"\n自动选择: 0x{best:08X}")
        lines.append(f"已保存到 settings.ini")
        self._hp_show("\n".join(lines))
        self.lbl_hp_r2.configure(text=f"✓ 地址已确定", fg="green")
        self.lbl_hp_addr_info.configure(text=f"当前血量地址: 0x{best:08X}")
        self.lbl_heal_status.configure(text="就绪，可开启自动治愈", fg="#2d6a4f")
        self.lbl_status.configure(text=f"血量地址: 0x{best:08X}")

    def _toggle_heal(self):
        """切换自动治愈"""
        if not self.hp_addr:
            messagebox.showwarning("提示", "请先扫描血量地址")
            return
        if not self.healing:
            try:
                self.heal_threshold = int(self.heal_threshold_var.get().strip())
            except ValueError:
                messagebox.showerror("格式错误", "请输入有效的血量阈值")
                return
            self.healing = True
            self.heal_stop.clear()
            self.btn_heal.configure(text="■ 关闭自动治愈")
            self.lbl_heal_status.configure(text="🟢 运行中… 血量不足时自动 F1", fg="#2d6a4f")
            threading.Thread(target=self._heal_loop, daemon=True).start()
        else:
            self.heal_stop.set()
            self.healing = False
            self.btn_heal.configure(text="▶ 开启自动治愈")
            self.lbl_heal_status.configure(text="已停止", fg="#888")

    def _heal_loop(self):
        """后台监控血量"""
        last_hp = 0
        try:
            while not self.heal_stop.is_set():
                hp = self.read_int32(self.hp_addr)
                self.root.after(0, lambda h=hp: self._update_hp_display(h))
                if hp is not None and hp < self.heal_threshold and hp != last_hp:
                    self._press_key(self.VK_F1)
                    self.root.after(0, lambda h=hp: self.lbl_heal_status.configure(
                        text=f"💚 治愈! (HP={h} < {self.heal_threshold})", fg="#e76f51"))
                last_hp = hp
                for _ in range(5):
                    if self.heal_stop.is_set(): return
                    time.sleep(0.2)
        except:
            pass
        finally:
            self.healing = False
            self.root.after(0, lambda: self.btn_heal.configure(text="▶ 开启自动治愈"))

    def _update_hp_display(self, hp):
        if hp is not None:
            color = "#c62828" if hp < self.heal_threshold else "#2d6a4f"
            self.lbl_hp_now.configure(text=str(hp), fg=color)
        else:
            self.lbl_hp_now.configure(text="---", fg="#888")

    # ==================== 隐身状态检测 ====================
    def _stealth_show(self, text):
        self.txt_stealth_result.configure(state="normal")
        self.txt_stealth_result.delete("1.0", "end")
        self.txt_stealth_result.insert("1.0", text)
        self.txt_stealth_result.see("1.0")
        self.txt_stealth_result.configure(state="disabled")

    def _dump_around_coord(self, size=512):
        """读取坐标地址周围的原始内存"""
        if not self.hP or not self.coord_addr:
            return None
        start = self.coord_addr - size // 2
        buf = ctypes.create_string_buffer(size)
        br = ctypes.c_size_t()
        st = NtReadVirtualMemory(self.hP, ctypes.c_void_p(start), buf, size, ctypes.byref(br))
        if st == 0 and br.value > 0:
            return start, bytes(buf.raw[:br.value])
        return None

    def _update_stealth_flag_ui(self):
        """更新隐身标志状态的 UI 显示"""
        if self.stealth_flag_addr:
            self.lbl_stealth_flag_info.configure(
                text=f"🏳 标志位: ✅ 已找到  地址=0x{self.stealth_flag_addr:08X}  隐身值={self.stealth_flag_value}",
                fg="#2d6a4f")
            self.btn_smart_stealth.configure(state="normal")
            self.lbl_smart_status.configure(text="就绪，可开启", fg="#2d6a4f")
        else:
            self.lbl_stealth_flag_info.configure(text="🏳 标志位: ❌ 未检测（点①②检测）", fg="#888")
            self.btn_smart_stealth.configure(state="disabled")
            self.lbl_smart_status.configure(text="需先检测标志位", fg="#888")

    def dump_snapshot(self):
        """dump 坐标周围内存 → 返回可比较的 bytes"""
        result = self._dump_around_coord(512)
        if not result:
            return None
        start, data = result
        return start, data

    def _stealth_scan_round1(self):
        """记录未隐身时的内存快照"""
        if not self.hP:
            self._try_connect()
            if not self.hP:
                messagebox.showerror("错误", "请以管理员运行")
                return
        snap = self.dump_snapshot()
        if not snap:
            self._stealth_show("❌ 读取内存失败")
            return
        self._stealth_snap1 = snap  # (start_addr, bytes)
        self._stealth_show(f"✅ 已记录未隐身状态\n起始地址: 0x{snap[0]:08X}\n数据大小: {len(snap[1])} 字节\n请按 F4 隐身后再点②")
        self.lbl_stealth_scan.configure(text="✓ 已记录", fg="green")
        self.btn_stealth_scan2.configure(state="normal")

    def _stealth_scan_round2(self):
        """记录隐身后的内存快照 → 比对差异"""
        if not hasattr(self, '_stealth_snap1'):
            messagebox.showwarning("提示", "请先点①记录未隐身状态")
            return
        snap2 = self.dump_snapshot()
        if not snap2:
            self._stealth_show("❌ 读取内存失败")
            return
        start1, data1 = self._stealth_snap1
        start2, data2 = snap2
        if start1 != start2 or len(data1) != len(data2):
            self._stealth_show("⚠ 两轮起始地址不同，不可比")
            return

        # 逐字节对比
        diffs = []
        for i in range(len(data1)):
            if data1[i] != data2[i]:
                addr = start1 + i
                diffs.append((i, addr, data1[i], data2[i]))

        if not diffs:
            self._stealth_show("❌ 未发现变化（可能地址不对或隐身不在坐标附近）")
            self.lbl_stealth_scan.configure(text="✗ 无变化", fg="red")
            return

        lines = [f"找到 {len(diffs)} 处差异（隐身前后）:"]
        for offset, addr, old, new in diffs[:20]:
            lines.append(f"  +{offset:+4d}  0x{addr:08X}  {old:3d}(0x{old:02X}) → {new:3d}(0x{new:02X})")
        if len(diffs) > 20:
            lines.append(f"  …还有 {len(diffs)-20} 处")

        # 智能判断：找变化最小（1~2字节范围）+ 值在正常范围（0~255）的标志位
        best = None
        for offset, addr, old, new in diffs:
            # 隐身标志通常是 0→1 或 0→某个小值
            if old == 0 and new in (1, 2, 3, 4, 8, 16, 32, 64, 128):
                best = (offset, addr, old, new)
                lines.append(f"\n🤖 推荐隐身标志:")
                lines.append(f"  偏移: +{offset:+4d}  地址: 0x{addr:08X}")
                lines.append(f"  未隐身={old}  隐身={new}")
                break
            elif new == 0 and old in (1, 2, 3, 4, 8, 16, 32, 64, 128):
                best = (offset, addr, old, new)
                lines.append(f"\n🤖 推荐隐身标志:")
                lines.append(f"  偏移: +{offset:+4d}  地址: 0x{addr:08X}")
                lines.append(f"  未隐身={new}  隐身={old}")
                break

        if best:
            offset, addr, old, new = best
            self.stealth_flag_addr = addr
            self.stealth_flag_offset = offset
            # 隐身时的值
            if old == 0:
                self.stealth_flag_value = new
            else:
                self.stealth_flag_value = old
            lines.append(f"\n已保存标志位，自动隐身将智能检测")

        self._stealth_show("\n".join(lines))
        self.lbl_stealth_scan.configure(text=f"✓ {len(diffs)} 处差异", fg="green")
        self._update_stealth_flag_ui()

    # ==================== ⏱ 定时隐身 ====================
    def _toggle_timer_stealth(self):
        """切换定时隐身"""
        if not self.timer_stealthing:
            try:
                interval = int(self.timer_interval_var.get().strip())
            except ValueError:
                messagebox.showerror("格式错误", "请输入有效的间隔秒数")
                return
            if interval < 5:
                messagebox.showwarning("提示", "间隔太短，建议 30~90 秒")
                return
            self.timer_interval = interval
            self.timer_stealthing = True
            self.timer_stealth_stop.clear()
            self.btn_timer_stealth.configure(text="■ 关闭定时隐身")
            self.lbl_timer_status.configure(text="🟢 运行中…", fg="#2d6a4f")
            threading.Thread(target=self._timer_stealth_loop, daemon=True).start()
        else:
            self.timer_stealth_stop.set()
            self.timer_stealthing = False
            self.btn_timer_stealth.configure(text="▶ 开启定时隐身")
            self.lbl_timer_status.configure(text="已停止", fg="#888")

    def _timer_stealth_loop(self):
        """后台定时按 F4"""
        try:
            self._press_key(self.VK_F4)
            self.root.after(0, lambda: self.lbl_timer_status.configure(
                text=f"🟢 F4 已按，等 {self.timer_interval} 秒", fg="#2d6a4f"))
            while not self.timer_stealth_stop.is_set():
                for _ in range(self.timer_interval):
                    if self.timer_stealth_stop.is_set(): return
                    time.sleep(1)
                self._press_key(self.VK_F4)
                self.root.after(0, lambda: self.lbl_timer_status.configure(
                    text=f"🟢 F4 已按，等 {self.timer_interval} 秒", fg="#2d6a4f"))
        except:
            pass
        finally:
            self.timer_stealthing = False
            self.root.after(0, lambda: self.btn_timer_stealth.configure(text="▶ 开启定时隐身"))

    # ==================== 🧠 智能隐身 ====================
    def _toggle_smart_stealth(self):
        """切换智能隐身"""
        if not self.smart_stealthing:
            if not self.stealth_flag_addr:
                messagebox.showwarning("提示", "请先点上面①②检测隐身标志位")
                return
            self.smart_stealthing = True
            self.smart_stealth_stop.clear()
            self.btn_smart_stealth.configure(text="■ 关闭智能隐身")
            self.lbl_smart_status.configure(text="🧠 检测中…", fg="#2d6a4f")
            threading.Thread(target=self._smart_stealth_loop, daemon=True).start()
        else:
            self.smart_stealth_stop.set()
            self.smart_stealthing = False
            self.btn_smart_stealth.configure(text="▶ 开启智能隐身")
            self.lbl_smart_status.configure(text="已停止", fg="#888")

    def _smart_stealth_loop(self):
        """后台检测隐身标志（字节），消失即补 F4"""
        try:
            self._press_key(self.VK_F4)
            self.root.after(0, lambda: self.lbl_smart_status.configure(
                text="🧠 已隐身，检测中…", fg="#2d6a4f"))
            while not self.smart_stealth_stop.is_set():
                for _ in range(60):
                    if self.smart_stealth_stop.is_set(): return
                    flag_val = self.read_byte(self.stealth_flag_addr)
                    if flag_val is not None and flag_val != self.stealth_flag_value:
                        self._press_key(self.VK_F4)
                        self.root.after(0, lambda: self.lbl_smart_status.configure(
                            text="🧠 隐身消失 → 已补 F4", fg="#e76f51"))
                        time.sleep(1)
                        break
                    time.sleep(1)
                else:
                    self._press_key(self.VK_F4)
                    self.root.after(0, lambda: self.lbl_smart_status.configure(
                        text="🧠 保险补按 F4", fg="#e76f51"))
        except:
            pass
        finally:
            self.smart_stealthing = False
            self.root.after(0, lambda: self.btn_smart_stealth.configure(text="▶ 开启智能隐身"))

    # ==================== TAB4: 设置（内存地址）====================
    def _build_settings_tab(self):
        # 可滚动的设置页
        outer = ttk.Frame(self.notebook)
        self.notebook.add(outer,text="⚙ 设置")
        canvas = tk.Canvas(outer,bg="#f5f0e8",highlightthickness=0)
        scrollbar = ttk.Scrollbar(outer,orient="vertical",command=canvas.yview)
        tab = ttk.Frame(canvas)
        tab.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((12,12),window=tab,anchor="nw",width=660)
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side="left",fill="both",expand=True)
        scrollbar.pack(side="right",fill="y")
        # 鼠标滚轮支持
        def _on_mousewheel(e):
            canvas.yview_scroll(int(-1*(e.delta/120)),"units")
        canvas.bind_all("<MouseWheel>", _on_mousewheel)
        tab.bind("<Destroy>", lambda e: canvas.unbind_all("<MouseWheel>"))

        # 内存地址设置
        frame_addr = ttk.LabelFrame(tab,text="内存坐标地址",padding=10)
        frame_addr.pack(fill="x",pady=(0,15))
        ttk.Label(frame_addr,text="当前地址:",font=("",9)).pack(anchor="w")
        row = ttk.Frame(frame_addr); row.pack(fill="x",pady=(5,0))
        self.addr_var = tk.StringVar(value=f"0x{self.coord_addr:08X}")
        entry_addr = ttk.Entry(row,textvariable=self.addr_var,font=("Consolas",12),width=20)
        entry_addr.pack(side="left",padx=(0,10))
        ttk.Button(row,text="应用地址",command=self._apply_addr,width=12).pack(side="left")
        ttk.Button(row,text="测试读取",command=self._test_addr,width=10).pack(side="left",padx=(10,0))
        tk.Label(frame_addr,text="格式: 0xXXXXXXXX  例如 0x0F0B387C",font=("",8),fg="#888").pack(anchor="w",pady=(5,0))

        # 文件写入测试（用于排查保存问题）
        frame_test = ttk.LabelFrame(tab,text="🔬 诊断工具",padding=10)
        frame_test.pack(fill="x",pady=(0,12))
        ttk.Label(frame_test,text="如果坐标记录保存失败，点下面按钮测试：").pack(anchor="w")
        row_test = ttk.Frame(frame_test); row_test.pack(fill="x",pady=(8,0))
        ttk.Button(row_test,text="▶ 测试写入文件",command=self._test_file_write,width=18).pack(side="left",padx=(0,10))
        self.lbl_test_result = tk.Label(row_test,text="",font=("",9),fg="#888",bg="white")
        self.lbl_test_result.pack(side="left")

        # 精确搜索（输入坐标直接找）
        frame_exact = ttk.LabelFrame(tab,text="🎯 精确搜索 — 输入坐标自动找地址",padding=12)
        frame_exact.pack(fill="x",pady=(0,12))
        ttk.Label(frame_exact,text="在游戏里看你当前坐标，填进去点搜索：").pack(anchor="w")
        row_exact = ttk.Frame(frame_exact); row_exact.pack(fill="x",pady=(8,0))

        ttk.Label(row_exact,text="X").pack(side="left")
        self.exact_x = tk.StringVar(value="")
        ttk.Entry(row_exact,textvariable=self.exact_x,font=("Consolas",13),width=10).pack(side="left",padx=(4,12))
        ttk.Label(row_exact,text="Y").pack(side="left")
        self.exact_y = tk.StringVar(value="")
        ttk.Entry(row_exact,textvariable=self.exact_y,font=("Consolas",13),width=10).pack(side="left",padx=(4,12))
        self.btn_exact = ttk.Button(row_exact,text="🔍 搜索",command=self._exact_search,width=12)
        self.btn_exact.pack(side="left",padx=(8,0))
        self.lbl_exact_status = tk.Label(row_exact,text="",font=("微软雅黑",9),fg="#888",bg="white")
        self.lbl_exact_status.pack(side="left",padx=10)

        self.exact_progress = ttk.Progressbar(frame_exact,orient="horizontal",length=500,mode="determinate")
        self.exact_progress.pack(fill="x",pady=(8,0))

        # 扫描结果文本框（可滚动、可复制）
        result_frame = ttk.Frame(frame_exact)
        result_frame.pack(fill="both",pady=(8,0),expand=True)
        self.txt_exact_result = tk.Text(result_frame,height=8,
            font=("Consolas",9),fg="#333",bg="#faf7f2",relief="solid",bd=1,
            padx=8,pady=6,wrap="none",state="disabled")
        vsb_result = ttk.Scrollbar(result_frame,orient="vertical",command=self.txt_exact_result.yview)
        self.txt_exact_result.configure(yscrollcommand=vsb_result.set)
        self.txt_exact_result.pack(side="left",fill="both",expand=True)
        vsb_result.pack(side="right",fill="y")

        # 说明
        frame_info = ttk.LabelFrame(tab,text="💡 使用说明",padding=10)
        frame_info.pack(fill="x")
        info_text = """① 打开游戏，看一眼你当前坐标
② 把 X, Y 填进上面输入框，点「搜索」
③ 工具自动扫内存找到地址并保存
④ 如果地址不对，说明变了坐标，再搜一次"""
        tk.Label(frame_info,text=info_text,font=("微软雅黑",9),fg="#555",
                 bg="#faf7f2",justify="left",anchor="w").pack(fill="x")

    def _apply_addr(self):
        raw = self.addr_var.get().strip()
        try:
            if raw.startswith("0x") or raw.startswith("0X"):
                new_addr = int(raw, 16)
            else:
                new_addr = int(raw)
            if new_addr <= 0 or new_addr > 0x7FFFFFFF:
                messagebox.showerror("错误","地址超出有效范围")
                return
            self.coord_addr = new_addr
            save_config(f"0x{new_addr:08X}")
            self.lbl_status.configure(text=f"✓ 地址已设为 0x{new_addr:08X}")
            if self.hP:
                xy = read_xy(self.hP, self.coord_addr)
                if xy:
                    self.lbl_coord.configure(text=f"坐标: ({xy[0]},{xy[1]})",fg="green")
                    messagebox.showinfo("成功",f"地址 0x{new_addr:08X} 读取成功!\n坐标: ({xy[0]}, {xy[1]})")
                else:
                    self.lbl_coord.configure(text="坐标: (读取失败)",fg="red")
                    messagebox.showwarning("注意",f"地址 0x{new_addr:08X} 能读到数据但可能不是坐标")
        except ValueError:
            messagebox.showerror("格式错误","请输入十六进制地址，如 0x0F0B387C")

    def _test_addr(self):
        if not self.hP:
            self._try_connect()
            if not self.hP:
                messagebox.showerror("错误","请以管理员运行")
                return
        raw = self.addr_var.get().strip()
        try:
            if raw.startswith("0x") or raw.startswith("0X"):
                test_addr = int(raw, 16)
            else:
                test_addr = int(raw)
        except ValueError:
            messagebox.showerror("格式错误","无效地址")
            return
        xy = read_xy(self.hP, test_addr)
        if xy:
            self.lbl_coord.configure(text=f"坐标: ({xy[0]},{xy[1]})",fg="green")
            messagebox.showinfo("测试结果",f"地址 0x{test_addr:08X}\n读取成功!\n坐标: ({xy[0]}, {xy[1]})")
        else:
            self.lbl_coord.configure(text="坐标: (读取失败)",fg="red")
            messagebox.showerror("测试失败",f"地址 0x{test_addr:08X}\n读取失败，请确认地址是否正确")

    def _test_file_write(self):
        """独立测试文件写入是否正常"""
        test_path = os.path.join(os.environ["USERPROFILE"], "Desktop", "辅助工具_测试保存.txt")
        try:
            with open(test_path, "w", encoding="utf-8") as f:
                f.write("笑傲江湖辅助工具 - 文件写入测试\n")
                f.write(f"时间: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write("如果看到这行字，说明文件写入正常 ✅\n")
            self.lbl_test_result.configure(text=f"✅ 成功! 已打开文件", fg="green")
            os.startfile(test_path)
            self.lbl_status.configure(text=f"✓ 测试文件已保存: {test_path}")
        except Exception as e:
            self.lbl_test_result.configure(text=f"❌ 失败: {e}", fg="red")
            self.lbl_status.configure(text=f"✗ 测试写入失败: {e}")

    # ==================== 自动找坐标 ====================
    def _exact_search(self):
        """自动扫描内存找坐标地址"""
        try:
            self.scan_x = int(self.exact_x.get().strip())
            self.scan_y = int(self.exact_y.get().strip())
        except ValueError:
            messagebox.showerror("格式错误","请填有效的数字坐标")
            return
        if not self.hP:
            self._try_connect()
            if not self.hP:
                messagebox.showerror("错误","请以管理员运行")
                return
        self.btn_exact.configure(state="disabled",text="扫描中…")
        self.exact_progress["value"] = 0
        self.lbl_exact_status.configure(text=f"扫描 X={self.scan_x}…",fg="#e65100")
        self._show_result("启动扫描线程…")
        self.lbl_status.configure(text="搜索坐标中…")
        threading.Thread(target=self._scan_thread,daemon=True).start()

    def _scan_thread(self):
        """完整扫描：逐块搜索X值，找到后验证是否实时更新"""
        try:
            xb = struct.pack("<I", self.scan_x)
            mbi = MEMORY_BASIC_INFORMATION()
            found = []; cursor = 0; checked = 0; regs = 0

            # 第一轮：找所有匹配 (X,Y) 的地址
            while cursor < 0x7FFFFFFF:
                ret = VirtualQueryEx(self.hP, ctypes.c_void_p(cursor), ctypes.byref(mbi), ctypes.sizeof(mbi))
                if not ret: break
                base_raw = mbi.BaseAddress
                base = 0 if base_raw is None else int(ctypes.c_size_t(base_raw).value)
                size = int(mbi.RegionSize)
                cursor = base + size
                if mbi.State != MEM_COMMIT: continue
                if not (mbi.Protect & (0x02|0x04|0x20)): continue
                if mbi.Type == MEM_MAPPED: continue
                if size <= 0: continue
                off = 0
                while off < size:
                    chunk = min(0x100000, size - off)
                    try:
                        buf = ctypes.create_string_buffer(chunk)
                        br = ctypes.c_size_t()
                        st = NtReadVirtualMemory(self.hP, ctypes.c_void_p(base+off), buf, chunk, ctypes.byref(br))
                        if st == 0 and br.value >= 4:
                            data = bytes(buf.raw[:br.value])
                            p = 0
                            while True:
                                pos = data.find(xb, p)
                                if pos == -1: break
                                if pos % 4 == 0 and pos + 8 <= len(data):
                                    yv = struct.unpack("<I", data[pos+4:pos+8])[0]
                                    if yv == self.scan_y:
                                        addr = base + off + pos
                                        if not any(abs(a-addr) < 128 for a,_,_ in found):
                                            found.append((addr, self.scan_x, self.scan_y))
                                p = pos + 1
                    except:
                        pass
                    off += chunk
                regs += 1

            if not found:
                self.root.after(0, lambda: self._search_done([], 0))
                return

            # 第二轮：验证地址是否实时更新
            self.root.after(0, lambda c=len(found): self._show_result(
                f"找到 {c} 组地址，验证中…（请走几步）"))
            time.sleep(3)

            # 读当前值，过滤掉没变的
            alive = []
            for addr, x, y in found:
                buf = ctypes.create_string_buffer(8)
                br = ctypes.c_size_t()
                st = NtReadVirtualMemory(self.hP, ctypes.c_void_p(addr), buf, 8, ctypes.byref(br))
                if st == 0 and br.value >= 8:
                    xy = struct.unpack("<II", buf.raw[:8])
                    # 看是否和扫描时不同（说明在变化）
                    dx = abs(xy[0] - x)
                    dy = abs(xy[1] - y)
                    if dx > 0 or dy > 0:
                        alive.append((addr, xy[0], xy[1]))

            # 如果全部没变，可能是用户没动；仍返回原始结果
            if not alive:
                alive = found

            self.root.after(0, lambda: self._search_done(alive, found, checked))
        except Exception as e:
            import traceback
            log_path = os.path.join(EXE_DIR, "scan_debug.txt")
            with open(log_path, "a", encoding="utf-8") as f:
                f.write(f"异常: {e}\n{traceback.format_exc()}")
            self.root.after(0, lambda: self._exact_fail(str(e)))

    def _show_result(self, text):
        """在结果文本框显示文本"""
        self.txt_exact_result.configure(state="normal")
        self.txt_exact_result.delete("1.0", "end")
        self.txt_exact_result.insert("1.0", text)
        self.txt_exact_result.see("1.0")
        self.txt_exact_result.configure(state="disabled")

    def _search_done(self, alive_pairs, all_pairs, total_checked):
        self.exact_progress["value"] = 100

        alive_set = {a for a, _, _ in alive_pairs}
        lines = [f"扫描完成，共 {len(all_pairs)} 个候选地址："]
        for addr, x, y in sorted(all_pairs, key=lambda c: c[0]):
            mark = "✓" if addr in alive_set else " "
            lines.append(f"  [{mark}] 0x{addr:08X}  →  ({x},{y})")

        # 写入文件
        result_path = os.path.join(EXE_DIR, "搜索结果.txt")
        with open(result_path, "w", encoding="utf-8") as f:
            f.write("笑傲江湖辅助工具 - 坐标搜索结果\n" + "="*40 + "\n")
            for addr, x, y in sorted(all_pairs, key=lambda c: c[0]):
                mark = "✓实时" if addr in alive_set else " 静态"
                f.write(f"{mark}  0x{addr:08X}  →  X={x}  Y={y}\n")
            if alive_pairs:
                f.write(f"\n自动选择的地址: 0x{alive_pairs[0][0]:08X}\n")

        if alive_pairs:
            best = alive_pairs[0][0]
            self.coord_addr = best
            save_config(f"0x{best:08X}")
            self.addr_var.set(f"0x{best:08X}")
            lines.append(f"")
            lines.append(f"✓ 自动选择: 0x{best:08X}  (已保存到 settings.ini)")
            # 复制到剪贴板
            self.root.clipboard_clear()
            self.root.clipboard_append(f"0x{best:08X}")
            self.lbl_exact_status.configure(text=f"✓ 0x{best:08X}  已复制",fg="#2d6a4f")
            self.lbl_status.configure(text=f"坐标地址: 0x{best:08X}")
            if self.hP:
                xy = read_xy(self.hP, self.coord_addr)
                if xy:
                    self.lbl_coord.configure(text=f"坐标: ({xy[0]},{xy[1]})",fg="#2d6a4f")
        else:
            lines.append("")
            lines.append("未找到实时更新的坐标（可能人物没动）")
            self.lbl_exact_status.configure(text="✗ 未验证",fg="#e76f51")

        lines.append(f"")
        lines.append(f"📁 已保存: 搜索结果.txt")
        self._show_result("\n".join(lines))
        self.btn_exact.configure(state="normal",text="🔍 重新搜索",command=self._exact_search)

    def _exact_fail(self, reason):
        self.lbl_exact_status.configure(text="✗ 错误",fg="#e76f51")
        self._show_result(str(reason))
        self.btn_exact.configure(state="normal",text="🔍 重新搜索",
                                 command=self._exact_search)
        self.exact_progress["value"] = 0
        self.lbl_status.configure(text="搜索失败")

    # ==================== 共用 ====================
    def _try_connect(self):
        info=find_window()
        if not info: self.lbl_conn.configure(text="● 未找到窗口",fg="red"); return
        self.hwnd=info["hwnd"]
        pid=wintypes.DWORD(); user32.GetWindowThreadProcessId(self.hwnd,ctypes.byref(pid))
        for flags in [0x0010|0x0400,0x1FFFFF]:
            h=kernel32.OpenProcess(flags,False,pid.value)
            if h: self.hP=h; break
        if self.hP: self.lbl_conn.configure(text=f"✓ 已连接 (PID={pid.value})",fg="green")
        else: self.lbl_conn.configure(text="✗ OpenProcess 失败，请以管理员运行",fg="red")

    def _poll_pos(self):
        if self.hP:
            try:
                xy=read_xy(self.hP, self.coord_addr)
                if xy: self.lbl_coord.configure(text=f"坐标: ({xy[0]},{xy[1]})",fg="green")
            except: pass
        self.root.after(1000,self._poll_pos)

    def _on_close(self):
        # 关窗口时保存未存的数据
        if self.recording:
            self.rec_stop.set()
            time.sleep(0.3)
        if self.recorded_points:
            self._save_now()
        if self.healing:
            self.heal_stop.set()
        if self.timer_stealthing:
            self.timer_stealth_stop.set()
        if self.smart_stealthing:
            self.smart_stealth_stop.set()
        if self.playing: self.play_stop.set()
        if self.hP: kernel32.CloseHandle(self.hP)
        self.root.destroy()

    def run(self): self.root.mainloop()

if __name__ == "__main__":
    try: App().run()
    except Exception as e:
        messagebox.showerror("错误",f"启动失败:\n{e}")
        with open(os.path.join(EXE_DIR,"crash.log"),"w") as f: f.write(traceback.format_exc())
