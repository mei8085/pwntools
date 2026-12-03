# SROP 栈契约分析报告：`SigreturnFrame` 的 SP 边界、`base` 语义与 `migrated`/错误信号

> 分析对象：pwntools 工作区 `/srv/fb2/mei8085/0753-pwntools-10-85a40b1e`
> 代码版本：`task/753` 分支，HEAD `640ff7297a09db4d0c5d1efa437f5f82838aa618`（*checksec: exit nonzero when a file cannot be checked (#2815)*，2026-11-25），工作树干净。
> 主要文件：`pwnlib/rop/srop.py`、`pwnlib/rop/rop.py`、`pwnlib/abi.py`、`pwnlib/context/__init__.py`、`pwnlib/log.py`。
> 分析方法：逐行阅读实际代码 + 在本机 Linux `6.8.0-151-generic`（x86_64）/ Python 3.12.3 上用自编译的非 PIE 目标做了 4 组端到端实测（amd64 / i386 × 自动 SP / 显式标签 SP），关键数字均来自实际运行输出。

---

## 1. 结论摘要（TL;DR）

1. **SROP 的续跑契约由帧内的栈指针字段（amd64 `rsp` @ 帧偏移 160；i386 `esp` @ 偏移 28）和指令指针字段（`rip` @ 168；`eip` @ 56）共同决定。** `sigreturn` 把整份上下文（含 SP/PC）交给内核恢复；恢复后 CPU 从帧内 PC 指向的代码继续。若该代码是 `syscall; ret` / `int 0x80; ret`（ROP 场景的典型 gadget），目标系统调用返回后的 `ret` 会**从帧内 SP 指向的内存取“下一段”的返回地址**——SP 上没有有效续跑槽，就会跳到 0 或垃圾地址，进程收到 `SIGSEGV`。

2. **两条“把帧放进链”的代码路径对 amd64 的帧尺寸认知不一致，这是本报告最关键的发现：**
   - `SigreturnFrame.__bytes__()`（`pwnlib/rop/srop.py:393-400`）按偏移表序列化**完整规范镜像**：amd64 为 **304 字节 / 38 个 qword**，其中偏移 `240..295` 是 7 个未命名的保留 qword（`sigcontext_64.reserved1[1..7]`），由零填充；i386 为 **80 字节 / 20 个 dword**，字段完全连续、无空洞。
   - `ROP.build()` 处理 `SigreturnFrame` 时（`pwnlib/rop/rop.py:971-985`）**只按 31 个（amd64）/ 20 个（i386）命名字段逐字压栈**。amd64 实际发射 **31×8 = 248 字节**，**省略了那 56 字节保留洞**；i386 仍是 80 字节，与镜像一致。
   - 已知 `base` 时的自动回填公式 `slot.sp = stack.next + len(slot)`（`pwnlib/rop/rop.py:974-975`）里 `len(slot)` 取的是规范长度 `self.size`（amd64=304，i386=80）。于是：
     - **i386**：自动 `esp = 帧首 + 80`，**精确等于 build 中帧后第一个链槽的地址**，边界严格成立；
     - **amd64**：自动 `rsp = 帧首 + 304`，比 build 实际帧尾（`帧首 + 248`）**远 56 字节（7 个指针宽）**。若调用方在帧后还接了链段，恢复后的 `ret` 会跳过前 7 个后续槽、落到第 8 个槽去取返回地址。

3. **`base` 已知与否决定 pwntools 是否替调用方维护续跑边界：**
   - `ROP(elf, base=...)` 给出链在内存中的真实起始地址时，`build()` 才会在帧 SP 为 `0/None` 时自动回填“帧尾地址”，且 `label()`/`ref()` 可用；
   - `base=None`（默认，对应 ASLR 下未知栈地址）时**不回填**，帧 SP 保持 0；即使事后调用 `rop.build(base=0x...)` / `rop.chain(base=0x...)` 临时给基址，自动回填条件判断的是构造器属性 `self.base`（`pwnlib/rop/rop.py:974` 与 `932-933`），**仍不触发**；`label()` 直接抛异常。此时续跑 SP 必须由调用方显式提供（泄漏的栈地址、固定缓冲、或 `frame.sp = rop.ref('label')` 式的标签解析——但标签本身也要求 `base`）。

4. **`migrated` 是构建期的单向“链已迁移/已终结”闩锁**（`pwnlib/rop/rop.py:687`）：由 `ROP.migrate()`（`rop.py:1422`）和高层 SROP 调用 `ROP._srop_call()`（`rop.py:1346`）置位。置位后 `raw()`、`call()`、`label()`、以及 `r.reg = ...`（经 `ROP.__call__ → raw`）全部经 `log.error` 抛出 `pwnlib.exception.PwnlibException`，链不能再追加。`build()/chain()/dump()/bytes(rop)` 不检查该标志，仍可导出已构建的字节。

5. **“错误信号”有两层，调用方处理方式不同：**
   - **Python 构建期**：所有契约违例（i386 未指定 kernel、未知寄存器、找不到 `syscall/int 0x80` gadget、找不到栈调整 gadget、`base` 未知打标签、重复标签、migrated 后追加、找不到 migrate gadget、标签不存在）都走 `pwnlib.log.Logger.error`，它**记录 ERROR 日志后无条件 `raise PwnlibException`**（`pwnlib/log.py:436-445`），属于可 `try/except` 的硬失败；
   - **目标运行期**：SP/PC 契约破坏时 pwntools 不抛异常，目标进程被内核杀死（实测 `SIGSEGV`，`poll()` 返回 `-11` / shell 退出码 139），调用方只能通过进程返回码、`p.corefile`、`recv` 的 `EOFError` 感知。

6. **实测验证（见第 7 节矩阵）**：在固定地址非 PIE 目标上，高层 `rop.call('write', [...])` + 已知 `base` 的链路，amd64 与 i386 都能正确完成 SROP 帧恢复并打出目标字符串（寄存器字段全部就位），但随后均因自动 SP 指向链外零页而 `SIGSEGV`；把帧 SP 用 `frame.sp = rop.ref('cont')` 显式指向帧后真实续跑块（`pop rdi/ebx; 0; pop rax/eax; exit; syscall/int80`）后，**两种架构都打印字符串并以退出码 0 干净退出**。这直接证明：**链上提供与实际布局一致的有效 SP，是系统调用返回后继续下一段的充分条件。**

---

## 2. 背景：一次 SROP 中栈被消费两次

SROP 的完整控制流涉及两次不同的栈消费，理解这一点是理解“栈契约”的前提：

```
攻击链（位于目标内存，起始地址 = ROP.base）
─────────────────────────────────────────────────────────────
链前缀（典型由 ROP._srop_call 生成的 Call）：
  [pop <syscall_nr>; ret 的 gadget 地址]
  [<SYS_sigreturn / SYS_rt_sigreturn 号>]      # amd64: 15 (rax)；i386: 11 (eax)
  [<syscall; ret> 或 <int 0x80; ret> gadget 地址]
SigreturnFrame（内核将从此处读取上下文）：
  ... 帧首 = 执行 sigreturn 指令时的 RSP/ESP ...
  ... 帧内 sp 字段  ──► sigreturn 恢复后的新 RSP/ESP
  ... 帧内 pc 字段  ──► sigreturn 恢复后的新 RIP/EIP（通常又指向 syscall gadget）
帧后的下一段（可选的续跑 ROP 块）：
  [下一个 gadget 地址][参数]...
```

- **第一次消费（内核读帧）**：链前缀把 `syscall` 号装入 `rax/eax`，`ret` 跳到 syscall 指令时，当前栈指针恰好指向**帧首**。Linux 的 `sigreturn/rt_sigreturn` 按该指针解析信号上下文（amd64 是 `struct ucontext` 布局，i386 是裸 `struct sigcontext` 布局，见第 3、4 节）。这一步只要求帧内容字段偏移正确。
- **第二次消费（帧内 SP 决定续跑）**：内核用帧值恢复全部寄存器，其中 **SP 被替换为帧内 `sp` 字段的值**，PC 被替换为帧内 `pc` 字段的值。帧内 PC 通常被设成同一个 `syscall; ret` gadget，于是帧描述的目标系统调用（如 `write`）执行；系统调用返回后，gadget 尾部的 `ret` 从**帧内 SP** 指向的位置弹出下一条指令地址。

因此题目所说“链上是否提供有效的 sp 会决定系统调用返回后能否继续执行下一段”，精确含义是：**帧内 SP 字段必须指向一块已映射、且其首 qword/dword 是合法下一段入口地址的内存**；pwntools 在 `ROP.build` 中尝试用“帧尾地址”自动满足这一点，但该启发式在 amd64 的紧凑展开路径上存在 56 字节偏差（第 5、6 节）。

模块文档字符串中的原始示例（`pwnlib/rop/srop.py:13-158`）刻意把 `frame.rsp/esp` 设成 `0xdeadbeef/0xdead0000` 这类无效值却仍能跑通，是因为示例把 `frame.pc` 指向的 `syscall:` 标签是**裸 `syscall`/`int 0x80` 指令，其后顺序紧跟 `exit:` 代码**（`srop.py:63-64`、`30-31`），目标 `write` 返回后直接落入 `exit` 系统调用结束进程，**从不执行 `ret`、从不解引用帧内 SP**。这是“终端式 SROP”，不依赖 SP 续跑契约。

---

## 3. amd64 帧字段与栈边界

### 3.1 偏移表（`pwnlib/rop/srop.py:179-184`）

amd64 的偏移表不是裸 `sigcontext`，而是完整的 `struct ucontext` 视图（与系统头 ` /usr/include/x86_64-linux-gnu/asm/sigcontext.h` 的 `struct sigcontext_64` 及 glibc `ucontext` 布局一致）：

| 帧偏移 | 字段名（pwntools） | 宽度 | 内核结构位置 | 说明 |
|---:|---|---:|---|---|
| 0 | `uc_flags` | 8 | `ucontext.uc_flags` | |
| 8 | `&uc` | 8 | `ucontext.uc_link` | 链接的上一 ucontext 指针，通常 0 |
| 16 | `uc_stack.ss_sp` | 8 | `uc_stack.ss_sp` | 信号栈指针 |
| 24 | `uc_stack.ss_flags` | 4(+pad) | `uc_stack.ss_flags` | |
| 32 | `uc_stack.ss_size` | 8 | `uc_stack.ss_size` | |
| 40 | `r8` | 8 | `uc_mcontext.r8` | mcontext 基址 = 40 |
| 48..96 | `r9 r10 r11 r12 r13 r14 r15` | 8×7 | sigcontext | |
| 104 | `rdi` | 8 | `di` | 系统调用参数 1 |
| 112 | `rsi` | 8 | `si` | 参数 2 |
| 120 | `rbp` | 8 | `bp` | |
| 128 | `rbx` | 8 | `bx` | |
| 136 | `rdx` | 8 | `dx` | 参数 3 |
| 144 | `rax` | 8 | `ax` | **系统调用号**（`frame.syscall`） |
| 152 | `rcx` | 8 | `cx` | |
| **160** | **`rsp`** | 8 | **`sp`** | **恢复后的栈指针——续跑契约核心** |
| **168** | **`rip`** | 8 | **`ip`** | **恢复后的指令指针（`frame.pc`）** |
| 176 | `eflags` | 8 | `flags` | |
| 184 | `csgsfs` | 8 | `cs`(u16)+`gs`+`fs`+`ss`(u16) | 打包成一个 qword；默认 `0x33`（`defaults['amd64']`，`srop.py:219`），即 64 位用户代码段 `__USER_CS=0x33` |
| 192 | `err` | 8 | | |
| 200 | `trapno` | 8 | | |
| 208 | `oldmask` | 8 | | |
| 216 | `cr2` | 8 | | |
| 224 | `&fpstate` | 8 | `fpstate` 指针 | 0 表示无 FPU 上下文 |
| 232 | `__reserved` | 8 | `reserved1[0]` | |
| 240..295 | （**无名空洞**） | 56 | `reserved1[1..7]` | `__bytes__` 零填充；`ROP.build` 不发射（见第 5 节） |
| **296** | **`sigmask`** | 8 | `ucontext.uc_sigmask` | 对应 CHANGELOG 中 `#2762 fix(srop): correct amd64 SigreturnFrame uc_sigmask offset`（`CHANGELOG.md:240`） |

实测（本机直接实例化）：

```text
len(SigreturnFrame()) = 304          # self.size == len(bytes(frame))
named fields = 31                    # 偏移表中 31 个命名键
serialized words = 38 qwords        # 304 / 8
gap in serialized image: (240, 296, 56)   # 唯一空洞
rsp offset = 160 ; rip offset = 168
```

系统调用号：amd64 上 `SigreturnFrame.syscall_register` 取自 `ABI.syscall(arch='amd64')` = `linux_amd64_syscall`，其 `syscall_register = 'rax'`（`pwnlib/abi.py:170`、`128-129`）；触发 sigreturn 用 `constants.SYS_rt_sigreturn = 15`（`_srop_call` 在 `SYS_sigreturn` 不存在时回退到 `SYS_rt_sigreturn`，`rop.py:1322-1325`）。可直接使用的 syscall 指令清单为 `['syscall']`（`srop.py:244`）。

### 3.2 栈边界（amd64）

- **规范帧镜像边界**：`[帧首, 帧首+304)`。`SigreturnFrame.__len__` 返回 `self.size`，它在 `__init__` 中由 `self.size = len(bytes(self))` 一次性确定（`srop.py:367`、`405-406`）；`__bytes__` 按排序偏移逐字段 `pack()` 并在偏移缺口处补零（`srop.py:393-400`），序列化时 `with context.local(arch=self.arch)` 保证按 64 位 qword 打包。
- **内核读取边界**：`rt_sigreturn` 以进入系统调用时的 `RSP` 为 ucontext 指针；它恢复寄存器所需的全部字段都在偏移 0..239 的连续前缀内（含 `rsp@160`、`rip@168`、段寄存器@184）。`uc_sigmask@296` 与保留区不参与寄存器恢复的正确性。
- **恢复后的新栈边界**：由帧内 `rsp` 值任意指定，与帧自身所在位置**没有强制关系**——它可以指向同一块链缓冲的尾部、另一个 `mmap`/BSS 缓冲、或（示例中的）无效地址。代码不校验该值的映射/对齐（x86 路径没有 SP 对齐警告；对齐 `warn_once` 只对 arm/aarch64，`srop.py:376-379`）。

---

## 4. i386 帧字段与栈边界

### 4.1 偏移表（`pwnlib/rop/srop.py:175-177`）

i386 使用的是**裸 `struct sigcontext_32`**（32 位传统 `sigreturn` 系统调用，号 11），偏移表与系统头 `struct sigcontext_32`（`/usr/include/x86_64-linux-gnu/asm/sigcontext.h:202-233`）逐字段对应，每个字段按 4 字节打包（段寄存器的高 16 位填充为 0）：

| 帧偏移 | 字段 | 说明 |
|---:|---|---|
| 0 / 4 / 8 / 12 | `gs` / `fs` / `es` / `ds` | 段选择子（各占 4 字节槽，低 16 位有效） |
| 16 | `edi` | |
| 20 | `esi` | |
| 24 | `ebp` | |
| **28** | **`esp`** | **恢复后的栈指针（`frame.sp`）** |
| 32 | `ebx` | 系统调用参数 1（i386 syscall ABI：`ebx`） |
| 36 | `edx` | 参数 3 |
| 40 | `ecx` | 参数 2 |
| 44 | `eax` | **系统调用号**（`frame.syscall`；`linux_i386_syscall`，`abi.py:169`） |
| 48 | `trapno` | |
| 52 | `err` | |
| **56** | **`eip`** | **恢复后的指令指针（`frame.pc`）** |
| 60 | `cs` | 默认值取决于内核架构，见 4.2 |
| 64 | `eflags` | |
| 68 | `esp_at_signal` | 信号递送时的 SP |
| 72 | `ss` | 默认段选择子 |
| 76 | `fpstate` | FPU 状态指针，0 |

实测：`len(frame) = 80`，20 个命名字段，偏移 `0,4,...,76` **全部连续、无空洞**，序列化恰好 20 个 dword。syscall 指令清单为 `['int 0x80']`（`srop.py:245`），触发号 `SYS_sigreturn = 11`（实测链中出现 `0x77`）。

### 4.2 `kernel` 参数与段默认值（i386 特有的调用方义务）

`SigreturnFrame.__init__` 被模块级 `@LocalContext` 装饰（`srop.py:358`；装饰器实现见 `pwnlib/context/__init__.py:1785-1817`：把 `kernel=` 等 Context 属性关键字临时写入 `context.local(...)`），因此 `SigreturnFrame(kernel='amd64')` 等价于在构造期间设置目标内核架构。

- 当 `context.arch == 'i386'` 且 `context.kernel is None` 时，构造直接 `log.error("kernel architecture must be specified")`（`srop.py:360-361`）→ 抛 `PwnlibException`。**i386 帧必须显式声明 kernel。**
- 默认段值表（`srop.py:216-218`）：
  - `kernel='i386'`（原生 32 位内核）：`cs=0x73`、`ss=0x7b`（`__USER_CS/__USER_DS` 的 i386 值）；
  - `arch='i386'` 且 `kernel='amd64'`（**32 位进程跑在 64 位内核上**，本机实测正是此情形）：先装入 `i386` 默认，再被 `i386_on_amd64` 覆盖为 **`cs=0x23`、`ss=0x2b`**（`srop.py:370-371`；x86-64 兼容模式的 `__USER32_CS/__USER32_DS`）。
- 实测高层 i386 链的 dump 中（`/tmp/srop_report/chain_i386_highlevel.txt`）：`0x804b068: 0x23 cs`、`0x804b074: 0x2b ss`，且帧恢复后 `write` 成功——证明段值与本机 compat ABI 匹配。若误用 `0x73/0x7b` 在 64 位内核上恢复，段加载会触发一般保护错误（进程 `SIGSEGV`）。

### 4.3 栈边界（i386）

规范镜像与 `ROP.build` 的逐字段展开**都是连续 80 字节**，不存在 amd64 那种保留洞差异。帧内 `esp@28` 同样是恢复后 `ret` 取续跑地址的栈指针；`eip@56` 指向 `int 0x80; ret` gadget 时，目标系统调用返回后的 `ret` 从该 `esp` 取下一槽。

---

## 5. `ROP.build` 如何摆放帧：自动 SP 公式与 amd64 的 56 字节偏差

### 5.1 帧入栈代码（`pwnlib/rop/rop.py:971-985`）

```python
elif isinstance(slot, srop.SigreturnFrame):
    stack.describe("Sigreturn Frame")

    if slot.sp in (0, None) and self.base:
        slot.sp = stack.next + len(slot)          # ← 自动续跑边界

    registers = [slot.registers[i] for i in sorted(slot.registers.keys())]
    for register in registers:
        value       = slot[register]
        ...
        stack.append(value)                        # ← 每个“命名字段”一个指针宽槽
```

要点：

- `address = stack.next` 在循环顶部取得（`rop.py:952`），进入本分支后尚未追加任何槽，所以这里的 `stack.next` 就是**帧在 DescriptiveStack 地址空间中的起始地址**（`DescriptiveStack.next` 按已入栈槽的 `_slot_len` 累加，`rop.py:491-496`、`461-467`）。
- `len(slot)` 走 `SigreturnFrame.__len__` → `self.size` = **规范序列化长度**（amd64 304 / i386 80）。
- 随后帧不是作为一个 bytes blob 入栈，而是**遍历偏移表的命名键，每个寄存器 append 一个 Python int**；第二遍构建再把 `Gadget`/`LabelUser`/`Padding` 等占位符解析成绝对地址（`rop.py:1078-1133`），最后 `ROP.chain()` 用 `packing.flat(...)` 按当前 `context.bytes`（amd64=8 / i386=4）拼成字节（`rop.py:1137-1148`）。

### 5.2 实测布局（构造 `ROP([], base=...)` 后 `build()` 枚举）

**amd64（base=`0x7fff0000`，帧为首槽，帧内 `rip=0x401000`）：**

```text
stack[ 0..29]  @0x7fff0000 .. 0x7fff00e8   30 个字段（uc_flags … __reserved），每槽 8 字节
stack[30]      @0x7fff00f0                 sigmask（紧凑位置 = 帧首+240，而非规范偏移 296）
stack[31]      @0x7fff00f8                 帧后用户追加的 0xAAAAAAAA（实际下一链槽）
build 总字节 = 256 = 32 槽 × 8
自动回填 frame.rsp = 0x7fff0130 = 帧首(0x7fff0000) + len(frame)(304)
实际紧凑帧尾       = 帧首 + 31×8 = 0x7fff00f8
偏差              = 0x7fff0130 - 0x7fff00f8 = 56 字节（7 个 qword）
```

**i386（base=`0xffffd000`，`kernel='i386'`）：**

```text
stack[0..19]  @0xffffd000 .. 0xffffd04c    20 个字段，每槽 4 字节，连续
stack[20]     @0xffffd050                  帧后 0xBBBBBBBB（实际下一链槽）
自动回填 frame.esp = 0xffffd050 = 帧首 + 80 = 实际下一链槽地址   ← 偏差 0
```

### 5.3 偏差的后果（续跑边界错位）

amd64 上自动 SP 表达的是“**按完整 ucontext 镜像计算的帧尾**”，而 `build` 真正发射到链上的是“**去掉 7 个无名保留 qword 的紧凑帧**”。两者差 56 字节。恢复后若帧内 PC 指向 `syscall; ret`：

- `ret` 从 `帧首+304` 取返回地址；
- 而调用方在 `rop.raw(frame)` 之后用 `rop.raw(...)` 接的第一个续跑槽位于 `帧首+248`；
- 于是 `ret` 越过紧凑帧后的前 7 个 qword（恰好是调用方放的前 7 个链槽/参数），把**第 8 个后续 qword** 当入口地址。若帧是链中最后一个槽（高层 `_srop_call` 路径正是如此，见第 6.3），`帧首+304` 已落在整条链字节之后（实测高层链尾 `base+272=0x403130`，自动 SP `0x403168`，超出链尾 `0x38`），该处是目标栈/BSS 上的既有数据（实验中为零），`ret` 跳到地址 0 → `SIGSEGV`。

需要强调：**寄存器恢复本身不受这个洞影响**——`rsp@160`、`rip@168`、参数寄存器、段寄存器都位于连续前缀，紧凑展开后仍在正确的内核偏移上（第 7 节实测 `write` 参数与字符串地址全部正确）。受影响的只有：(a) 自动 SP 指向的续跑边界；(b) 内核从规范偏移 296 读取的 `uc_sigmask`（紧凑布局把 `sigmask` 字放在了偏移 240，偏移 296 处读到的是链外内存；实验中为零掩码，无副作用，但在真实栈上可能带入垃圾信号掩码）。

i386 没有这个问题：20 个字段与偏移表一一对应且无洞，自动 SP 精确等于帧后第一槽。但在高层 `_srop_call` 路径里帧同样是末槽且链被锁死（第 6.3），精确的边界地址上也没有放置续跑代码，所以实测同样崩溃——**边界算术正确 ≠ 边界上存在有效下一段**。

---

## 6. `base` 已知与未知时的续跑边界

### 6.1 `base` 的来源与作用

- 构造器参数 `base`：“Stack address where the first byte of the ROP chain lies, if known.”（`rop.py:661`、赋值 `self.base = base`，`rop.py:683`）。它是整条链地址解析的原点：`build(base=None)` 时 `base = self.base or 0`（`rop.py:932-933`），`DescriptiveStack(base)` 据此给每个槽编址（`rop.py:935`、`484-487`），`dump()` 的地址列、标签地址、`LabelUser` 解析都依赖它。
- 自动 SP 回填的守卫是 **`if slot.sp in (0, None) and self.base:`**（`rop.py:974`）——注意判断的是**构造器属性 `self.base`**，不是 `build()` 的形参。

实测三种情形（`ROP([])` / `ROP([], base=...)`）：

| 构造方式 | build 调用 | 构建后 `frame.sp` | 含义 |
|---|---|---:|---|
| `ROP([])`（`base=None`） | `r.build(base=0x7fff0000)` | `0` | 栈按 `0x7fff0000` 编址（dump/标签可用该次 base），但**不回填帧 SP** |
| `ROP([], base=0x7fff0000)` | `r.build()` | `0x7fff0130`（= 帧首 `0x7fff0000`+304） | 自动边界生效（帧为首槽时） |
| `ROP([], base=...)` 且显式 `frame.rsp=0x12345678` | `r.build()` | `0x12345678` | 调用方显式值优先，启发式不覆盖 |

另外，`build()` 会**就地修改帧对象**（`slot.sp = ...`），所以一次 base 已知的构建之后，`frame.sp` 即呈现为推断边界；重复构建不会再改（值已非 0）。

### 6.2 base 已知时的续跑边界（三种用法）

1. **依赖自动边界（最简单，但 amd64 有 56 字节错位）**：`ROP(e, base=链首地址)` + `r.raw(frame)` 且不设 `frame.sp`。i386 可直接把续跑块接在帧后（边界精确）；amd64 若要接续跑块，需要么手动补偿 56 字节（不推荐、脆弱），要么用下面的标签法。
2. **标签 + 引用（推荐，两架构均精确，已实测）**：在帧后立即 `r.label('cont')` 放置真实续跑块，并令 `frame.sp = r.ref('cont')`。`LabelUser` 作为帧的 `rsp` 字段值被 append 进栈，在构建第三遍按标签实际地址解析（`rop.py:1124-1133`）；标签地址由**紧凑布局的真实槽位**算出（`LabelMarker` 占 0 长度，`_slot_len` 特判，`rop.py:463-464`、`1106-1112`），因此天然绕开 amd64 保留洞偏差。标签 API 的前置条件正是 `self.base is not None` 且 `not self.migrated`（`rop.py:1217-1220`）。
3. **显式绝对地址**：若通过泄漏知道续跑段地址（或链位于固定/可预测缓冲，如非 PIE BSS），直接 `frame.sp = <next_segment_addr>`。实测目标正是非 PIE、链读入固定 `buf=0x403020`(amd64)/`0x0804b020`(i386)，等价于“base 已知”。

### 6.3 base 未知时（默认 `ROP(elf)`，典型 ASLR 栈）

- 自动边界关闭，`frame.sp/esp` 保持 0；若直接使用，sigreturn 恢复后 SP=0，帧内 PC 指向的 syscall 即使成功，尾部 `ret` 也会从地址 0 取指 → `SIGSEGV`。
- `r.label(...)` 立即 `log.error('Cannot set label on a ROP chain with unknown base address')` 并抛异常（`rop.py:1217-1218`，docstring 示例 `rop.py:1191-1197`），所以标签法在无 base 时不可用；`r.ref()` 占位符若指向未定义标签，构建时 `log.error('No such label: %r')`（`rop.py:1130`）。
- 调用方的正确做法：
  - 先泄漏链所在栈地址（或利用固定映射/`jmp rsp` 等），再用该地址构造 `ROP(e, base=leaked)` 或在帧中显式写入真实 SP；
  - 或采用文档字符串的**终端式帧**：`frame.sp` 随便给（如 `0xdeadbeef`），让 `frame.pc` 指向**裸 syscall 且其后顺序接 exit/execve** 的代码，使 SP 永不被 `ret` 解引用；`execve`/`exit` 类系统调用本身不返回，天然不需要续跑边界。
- 注意 `rop.call('write', ...)` 高层 SROP 路径（`_srop_call`）**不依赖调用方提供 base**：它生成的帧 SP 留空，只有当 ROP 构造时带了 `base` 才会自动回填。该路径在设计上被声明为“不期望恢复”，并随即把链标记为 migrated（见第 8 节）。

---

## 7. 端到端实测：四种组合的续跑结果

### 7.1 实验设置（可复现）

- 用系统 `as`/`ld`（无容器、无第三方汇编器）手工构建两个静态、非 PIE 目标，各含：固定 BSS 链缓冲 `buf`（amd64 `0x403020`，i386 `0x0804b020`）、`.rodata` 字符串 `message`（amd64 `0x402000`，22 字节 `"HELLO-FROM-SROP-AMD64\n"`；i386 `0x0804a000`，21 字节 `"HELLO-FROM-SROP-I386\n"`）、gadget `pop rax/eax; ret`、`pop rdi/ebx; ret`、以及唯一的 `syscall; ret`(`0x401025`) / `int 0x80; ret`(`0x8049026`)。
- 目标入口先 `read(0, buf, 4096)`（通过调用专用 syscall gadget，保证二进制中只有一条 syscall 指令且它以 `ret` 结尾），再 `lea rsp/esp, [buf]; ret`——**精确建模“ROP 链位于已知 base=`buf`，由一条 `ret` 消费链首”**。
- 用工作区代码（`PYTHONPATH=<repo>` + 含 pwntools 依赖的 Python 3.12 venv）构造链，分别用 `subprocess`/shell 重定向喂入，观测 stdout 与等待状态。

### 7.2 矩阵结果

| 用例 | 架构 / 构造方式 | 帧 SP 来源 | stdout | 进程结果 |
|---|---|---|---|---|
| **A** | amd64；`ROP(e, base=buf)` + `r.call('write',[1,msg,22])`（`_srop_call`） | 自动 `rsp=0x403168`（=帧首 `0x403038`+304；链尾 `0x403130`，超出 0x38） | 恰好 `HELLO-FROM-SROP-AMD64\n`（22 B） | **SIGSEGV**，shell 退出码 139 / `poll=-11` |
| **B** | amd64；手工前缀+帧，`frame.sp = r.ref('cont')`，帧后标签接 `pop rdi;0; pop rax;60(exit); syscall;ret` | 标签解析为 `0x403130`（真实续跑块首，=紧凑帧尾） | `HELLO-FROM-SROP-AMD64\n` | **退出码 0** |
| **C** | i386（`arch=i386, kernel=amd64`）；`ROP(e, base=buf)` + `r.call('write',[1,msg,21])` | 自动 `esp=0x0804b07c`（=帧首 `0x0804b02c`+80 = 链尾，偏差 0） | 恰好 `HELLO-FROM-SROP-I386\n`（21 B） | **SIGSEGV**（139 / -11） |
| **D** | i386；手工帧 + `frame.sp = r.ref('cont')`，续跑块 `pop ebx;0; pop eax;1(exit); int 0x80;ret` | 标签解析为 `0x0804b07c`（真实续跑块首） | `HELLO-FROM-SROP-I386\n` | **退出码 0** |

A/C 的链 dump 关键行（实际 `rop.dump()` 输出）：

```text
# A: chain_amd64_highlevel.txt
0x403020: 0x40101d pop rax; ret                         # 外层 sigreturn Call
0x403028: 0xf      [arg0] rax = SYS_rt_sigreturn
0x403030: 0x401025 SYS_sigreturn, syscall; ret
0x403038: 0x0      Sigreturn Frame, uc_flags            # 帧首（进入 syscall 时 RSP）
...
0x4030d8: 0x403168 rsp                                  # 自动 SP = 帧首+304
0x4030e0: 0x401025 rip = syscall; ret
0x4030f0: 0x33     csgsfs
0x403128: 0x0      sigmask                               # 紧凑布局末槽；链尾 0x403130

# C: chain_i386_highlevel.txt
0x804b020: 0x804901e pop eax; ret
0x804b024: 0x77     [arg0] eax = SYS_sigreturn         # 11
0x804b028: 0x8049026 int 0x80; ret
0x804b02c: 0x0      Sigreturn Frame, gs                # 帧首
...
0x804b048: 0x804b07c esp                                # 自动 SP = 帧首+80 = 链尾
0x804b064: 0x8049026 eip = int 0x80; ret
0x804b068: 0x23     cs
0x804b074: 0x2b     ss
0x804b078: 0x0      fpstate                            # 帧末；链尾 0x804b07c
```

B/D 的标签法 dump（amd64）显示 SP 字段被解析为真实续跑块：

```text
0x4030d8: 0x403130 rsp, <L:cont>+0x0
0x4030e0: 0x401025 rip = syscall; ret
...
cont:
0x403130: 0x40101f pop rdi; ret
0x403138: 0x0
0x403140: 0x40101d pop rax; ret
0x403148: 0x3c     SYS_exit
0x403150: 0x401025 syscall; ret
```

**解读**：A/C 证明 SROP 帧字段（含两种架构的段默认值）被本机内核正确恢复、目标系统调用成功；崩溃发生在系统调用返回后的 `ret` 解引用自动 SP 时——A 是 amd64 56 字节错位 + 链外零，C 是边界虽精确但末槽之外无续跑段。B/D 证明只要帧 SP 指向与**实际发射布局**一致的续跑块，“系统调用返回 → 下一段 → exit”在两种架构上都闭环。

### 7.3 辅助观察：`frame.pc` 处 gadget 的尾部形态也参与决定续跑

早期一版目标中，`_srop_call` 的 `find_gadget(['syscall'])`（前缀匹配，`rop.py:1350-1358`，不要求末指令为 `ret`）选中了 `_start` 里 `read` 用的裸 `syscall`，其后续字节恰是实验桩的 `lea rsp,[rip+buf]; ret`。结果 A 用例表现为**字符串被无限重复打印**（write → 落入 `lea rsp,buf; ret` → 重跑链前缀 → 再次 sigreturn → 同一帧再次 write），而非崩溃。这说明续跑边界是**帧内 SP 与帧内 PC 所指代码的尾部/顺流指令共同决定**的；`rop.py:1343-1345` 的注释正反映了这一设计判断：

> “We do not expect to ever recover after the syscall, as it would require something like 'int 0x80; ret' which does not ever occur in the wild.”

即高层 SROP 路径把“恢复后继续”视为不可假设，因此置 `migrated=True`（第 8 节）。此外 `find_gadget` 只按指令前缀匹配、返回字典序中第一个命中（`rop.py:1356-1358`），在含多条 syscall 的真实二进制里可能选到裸 syscall 而非 `syscall; ret`，调用方若要精确控制续跑应自行用 `find_gadget(['syscall','ret'])` 取完整 gadget 并手工构图（如 B/D）。

---

## 8. `migrated` 状态及其对调用方的影响

### 8.1 状态定义与置位点

```python
# pwnlib/rop/rop.py:685-687
#: Whether or not the ROP chain directly sets the stack pointer to a value
#: which is not contiguous
self.migrated = False
```

`migrated` 是一个**构建期布尔闩锁**，表示链已经通过显式栈迁移或 SROP 帧把 SP 交到一个与当前线性链不连续（或不再可线性追加）的上下文。置 `True` 的位置只有两处：

1. **`ROP.migrate(next_base)` 成功**（`rop.py:1406-1422`）：用 `pop rsp/esp; <next_base>`（`rop.py:1413-1415`）或 `pop rbp/ebp; <next_base-bytes>; leave; ret`（`rop.py:1416-1419`）把栈迁到新基址；找不到 gadget 时 `log.error('Cannot find the gadgets to migrate')` 抛出且**不会**执行到置位语句（`rop.py:1420-1422`）。传入另一个 `ROP` 时取其 `.base`（`rop.py:1408-1409`）。
2. **`ROP._srop_call()` 完成 `Call`+`frame` 入链后无条件置位**（`rop.py:1339-1346`）：

   ```python
   self.raw(call)
   self.raw(frame)
   # We do not expect to ever recover after the syscall, ...
   self.migrated = True
   return True
   ```

   触发路径：`ROP.call(resolvable, arguments)` 中，若名字无法解析为符号/地址（`addr` 为假），则尝试 `_srop_call`（`rop.py:1287-1292`）；例如 `rop.call('write', [1, buf, n])` 在无 `write` 符号的最小 ELF 上即走 SROP。`_srop_call` 使用 `ABI.sigreturn()`（`SigreturnABI.returns = False`，`pwnlib/abi.py:135-140`；实例 `linux_amd64_sigreturn/linux_i386_sigreturn`，`abi.py:180-181`），所以 `build()` 的 Call 分支不会为它追加“返回地址槽/栈参数调整”逻辑（`rop.py:1021` 的 `if slot.abi.returns:` 被跳过）——这与“PC/SP 都由帧加载、不需要返回槽”的 ABI 注释一致。

### 8.2 守卫点与异常行为（实测）

所有变更链的公开入口在 `migrated=True` 后都会调用 `log.error`：

| 入口 | 守卫位置 | 抛出的 `PwnlibException` 消息（实测） |
|---|---|---|
| `ROP.raw(value)` | `rop.py:1398-1399` | `Cannot append to a migrated chain` |
| `ROP.call(...)` | `rop.py:1274-1275`（入口最先检查） | `Cannot append to a migrated chain` |
| `ROP.label(name)` | `rop.py:1219-1220`（在 base 检查之后） | `Cannot set label on a migrated chain` |
| `r.rax = x` / `r({...})` | `ROP.__setattr__ → self({attr:value})`（`rop.py:1856-1857`）→ `ROP.__call__ → self.raw(...)`（`rop.py:834-839`） | 同 `raw` |
| `ROP.migrate(...)` 自身 | 其内部 `self.raw(pop_sp)` 等发生在置位之前，不受阻；重复调用则第二次的 `raw` 会被守卫拦截 | `Cannot append to a migrated chain` |

`log.error` 的语义是“记录后抛 `pwnlib.exception.PwnlibException`”（`pwnlib/log.py:436-445`：`self._log(ERROR, ...)` 后 `raise PwnlibException(msg % args)`，标注 `-> NoReturn`）。本机实测五条错误信号全部如预期抛出（见 8.3 输出）。

**对调用方的实际影响：**

- 高层 SROP 调用（`rop.call('some_syscall', ...)`）是**链式构造的终点**：执行完之后不能再 `rop.raw(...)`、`rop.label(...)`、`rop.xxx = ...` 或再 `rop.call(...)`，否则在构造期直接异常。想在 SROP 之后接续跑段，应在同一条链里**先规划完整布局**，或改用 `rop.raw(frame)` 手工放入 `SigreturnFrame`——注意 `raw(frame)` **不会**设置 `migrated`（只有 `_srop_call` 和 `migrate` 会），因此帧后仍可追加标签与续跑块（用第 6.2 节标签法保证 SP 边界精确）。
- `migrated` 不影响**导出**：`ROP.build()`、`chain()`、`dump()`、`__bytes__`/`__flat__`/`__flat_at__`（`rop.py:1137-1148`、`1424-1432`）均不检查该标志；`_srop_call` 置位后 `bytes(rop)` 照常产出完整链（用例 A/C 即如此）。
- 异常抛出点都在**任何追加动作之前**（`raw` 守卫在 append 前；`call` 守卫在解析/构造前；`label` 守卫在创建 `LabelMarker` 前），所以被拒操作不会污染 `_chain`；但 `migrate()` 在找到 gadget 后会先写入 pivot 槽再置位，若其后的操作失败，链中已包含迁移槽——调用方不应假设失败后对象可继续增量编辑，稳妥做法是一次性构造或重建 `ROP`。
- `migrated` 纯粹是 pwntools 的**构建期元数据**，不会写入 payload，也不反映目标进程的真实状态；目标端是否真的迁移成功取决于帧 SP/PC 的运行时契约（第 7 节），与该标志无关。

### 8.3 错误信号实测摘录（本工作区代码，Python 3.12 + venv）

```text
append after _srop_call migrated (amd64 rop_a) -> PwnlibException: Cannot append to a migrated chain
label after migrated (rop_a)                   -> PwnlibException: Cannot set label on a migrated chain
label on ROP with base=None                    -> PwnlibException: Cannot set label on a ROP chain with unknown base address
SigreturnFrame i386 without kernel             -> PwnlibException: kernel architecture must be specified
set unknown register                           -> PwnlibException: Unknown register 'not_a_reg' (not in [...31 names...])
```

此外代码中同类硬错误还有：

- `_srop_call` 在 ELF 中找不到任何 `syscall_instructions` 对应 gadget：`log.error("Could not find any instructions in %r" % ...)`（`rop.py:1309-1314`）——发生在 `raw(call)/raw(frame)` 之前，链未被修改、`migrated` 仍为 False；
- `build()` 为 Call 的栈参数寻找 `add sp, ...; ret` 调整 gadget 失败：`log.error("Could not find gadget to adjust stack by %#x bytes" % fix_bytes)`（`rop.py:1033-1036`）；
- 标签重名：`Label %r already exists`（`rop.py:1221-1222`）；
- `build()` 解析不到 `LabelUser` 对应标签：`No such label: %r`（`rop.py:1129-1130`）。

---

## 9. 运行期错误信号：SP 契约失败时目标侧发生什么

pwntools 的 Python 异常只覆盖**构建期**契约；payload 发出去之后，SP/PC 无效由目标内核/CPU 以信号形式呈现：

| 契约破坏情形 | 目标行为（本机实测/架构推论） | 调用方观测方式 |
|---|---|---|
| 帧内 SP 指向未映射/零页，且帧内 PC 是 `syscall; ret` | 目标系统调用可能已成功（如 A/C 的 `write` 已输出），随后 `ret` 取到非法返回地址 → `SIGSEGV`（si_code 通常为 `SEGV_MAPERR`，地址 0） | `p.poll(block=True)` 返回 `-11`；shell 退出码 139；`p.recv` 在输出后抛 `EOFError`；可 `p.corefile` 查 `core.sp`/`core.pc` |
| 帧内 SP 指向有效但内容是垃圾/错位（amd64 56 字节偏差的典型后果） | `ret` 跳到链外第 8 个后续槽所解释的任意地址，大概率 `SIGSEGV`，也可能误入其他 gadget | 同上；用 `rop.dump(base=...)` 核对 SP 字段值与各槽地址/`(+off)` 注释（`DescriptiveStack.dump`，`rop.py:513-537`） |
| 帧本身所在内存不可读（sigreturn 取帧失败） | 内核 `rt_sigreturn/sigreturn` 拷贝上下文失败 → 强制 `SIGSEGV`（badframe），寄存器恢复不发生 | 无预期输出；进程在 sigreturn 前后崩溃 |
| 段选择子错误（如 i386-on-amd64 误用 `cs=0x73`） | 恢复 `cs/ss` 时段加载故障 → `SIGSEGV`/`SIGGPF` | 核心转储中查看 cs/ss |
| 帧内 PC 指向裸 syscall 且后续顺流代码改变控制流 | 不一定崩溃：可能重复执行/循环（第 7.3 节实测重复 `write`）、或落入程序原有逻辑 | 输出重复、进程不退出；需 `timeout`/`p.kill()` |
| 帧内 SP 对齐/权限问题 | x86 通常不强制栈对齐；但 `ret` 目标不可执行仍会故障 | 核心转储 |

pwntools 侧对应的进程 API 行为：`process` 以管道连接 stdin/stdout，子进程被信号杀死时 `poll()`/`wait()` 给出负信号号（实验中 `subprocess` 返回 `-11`）；这与构建期 `PwnlibException` 是两条完全不同的错误通道，调用方应分别处理（构建用 `try/except PwnlibException`，运行用返回码/核心转储/超时）。

---

## 10. 给调用方的实践清单

1. **优先使用完整帧直送模式做“单次终端 SROP”**（模块文档字符串模式）：`SigreturnFrame()` 后显式设置 `rax/eax` 系统调用号、参数寄存器、`pc` 指向裸 syscall 且其后接 `exit`/`execve` 顺流代码，`send(bytes(frame))`。此时 `bytes(frame)` 是完整规范镜像（amd64 304 / i386 80），SP 可设为任意值（只要不被 `ret` 解引用）；i386 记得 `SigreturnFrame(kernel=...)` 且在 64 位内核上用 `kernel='amd64'` 取得 `cs=0x23/ss=0x2b`。
2. **要在 SROP 后继续接 ROP 段时，不要依赖高层 `rop.call('sys', ...)` 之后再追加**（它会置 `migrated` 并拒绝追加）。改为手工构图：
   - `rop = ROP(e, base=<链首真实地址>)`（地址未知就先泄漏或用固定缓冲）；
   - 手工放 `pop <nr>; ret` + sigreturn 号 + `syscall;ret` + `frame`（用 `rop.raw(...)`，不触发 migrated）；
   - `rop.label('cont')` 后接真实续跑块，并 `frame.sp = rop.ref('cont')`——**这是 amd64 下规避 56 字节紧凑展开偏差的最稳写法**，两架构均已实测 exit 0；
   - 帧内 `frame.pc` 最好显式取 `find_gadget(['syscall','ret'])` 的完整 gadget，避免 `find_gadget(['syscall'])` 前缀命中裸 syscall 导致续跑语义取决于顺流指令。
3. **理解自动 SP 的适用边界**：`base` 已知且帧 SP 留空时，pwntools 按 `帧首 + len(frame)` 回填。i386 该值就是帧后第一槽；amd64 该值比 `ROP.build` 实际紧凑帧尾远 56 字节——若坚持用自动值并在帧后直接接槽，需自行把续跑块放到 `帧首+304` 对应的位置（或在帧与续跑之间补齐 7 个 qword 占位，使发射布局与规范镜像一致；但更推荐标签法）。
4. **`base=None` 时不要期待任何自动边界/标签**：要么获得链地址后以 `base=` 构造，要么显式写死有效 SP，要么把 SROP 设计成终端调用。
5. **把 `migrated` 当“链已定稿”信号**：`_srop_call`/`migrate` 之后只导出、不再编辑；把所有追加/标签/寄存器赋值放在 SROP 之前，或像第 2 条那样绕过高层路径。
6. **错误处理分层**：构建期捕获 `pwnlib.exception.PwnlibException` 并根据消息定位（kernel/base/migrated/unknown register/gadget）；运行期检查 `process.poll()` 信号号与输出，必要时用 `p.corefile` 核对恢复后的 `rsp/rip` 与帧 SP 指向的内存。
7. **用 `rop.dump(base=...)` 核对契约**：dump 会逐槽给出地址、字段描述与 `(+off)` 相对偏移（`rop.py:513-537`），是确认“帧内 SP 值 == 续跑块真实地址”的最直接手段；本报告第 7 节的地址数字即由该 dump 与 `build()` 枚举交叉得到。

---

## 附录 A：关键代码位置索引

| 主题 | 位置 |
|---|---|
| i386 帧偏移表 | `pwnlib/rop/srop.py:175-177` |
| amd64 帧偏移表（含 `sigmask@296`） | `pwnlib/rop/srop.py:179-184` |
| 段默认值 `0x73/0x7b`、`0x23/0x2b`、`0x33` | `pwnlib/rop/srop.py:216-223` |
| SP/PC 寄存器名映射 | `pwnlib/rop/srop.py:225-239` |
| syscall 指令清单 | `pwnlib/rop/srop.py:243-250` |
| `SigreturnFrame.__init__`（kernel 报错、`size`、默认段覆盖） | `pwnlib/rop/srop.py:358-371` |
| 未知寄存器错误 / ARM SP 对齐警告 | `pwnlib/rop/srop.py:373-380` |
| `__bytes__` 偏移补零序列化 | `pwnlib/rop/srop.py:393-400` |
| `__len__ = self.size` | `pwnlib/rop/srop.py:405-406` |
| `arguments`（syscall 参数寄存器切片） | `pwnlib/rop/srop.py:423-431` |
| `sp`/`pc`/`syscall` 属性 | `pwnlib/rop/srop.py:433-459` |
| `_slot_len`（int/Gadget/LabelUser = `context.bytes`） | `pwnlib/rop/rop.py:461-467` |
| `DescriptiveStack.next/dump` | `pwnlib/rop/rop.py:491-496`、`513-537` |
| `ROP.__init__`（`base`、`migrated=False`） | `pwnlib/rop/rop.py:657-692` |
| `ROP.build` base 原点 | `pwnlib/rop/rop.py:932-935` |
| **帧分支与自动 SP 公式** | `pwnlib/rop/rop.py:971-985`（公式在 `974-975`） |
| 第二/三遍占位符解析、标签解析 | `pwnlib/rop/rop.py:1078-1133` |
| `chain()`/`dump()` | `pwnlib/rop/rop.py:1137-1158` |
| `label()` 三重守卫 | `pwnlib/rop/rop.py:1217-1225` |
| `ref()` | `pwnlib/rop/rop.py:1227-1262` |
| `call()` migrated 守卫与 SROP 分派 | `pwnlib/rop/rop.py:1274-1292` |
| `_srop_call()`（gadget 搜索、构帧、置 migrated） | `pwnlib/rop/rop.py:1296-1348`（置位 `1346`） |
| `find_gadget` 前缀匹配 | `pwnlib/rop/rop.py:1350-1358` |
| `raw()` migrated 守卫 | `pwnlib/rop/rop.py:1398-1399` |
| `migrate()` 与置位 | `pwnlib/rop/rop.py:1406-1422` |
| 寄存器赋值经 `__call__ → raw` | `pwnlib/rop/rop.py:803-841`、`1853-1860` |
| `log.error` 记录后抛 `PwnlibException` | `pwnlib/log.py:436-445` |
| `SigreturnABI.returns = False` | `pwnlib/abi.py:135-140`；amd64/i386 实例 `pwnlib/abi.py:169-181` |
| `context.kernel` 默认 None 与校验器 | `pwnlib/context/__init__.py:364`、`832-844` |
| `@LocalContext`（`kernel=` 关键字生效） | `pwnlib/context/__init__.py:1785-1817` |
| 内核 UAPI 帧结构对照 | `/usr/include/x86_64-linux-gnu/asm/sigcontext.h:202-275`（`sigcontext_32`/`sigcontext_64`） |

## 附录 B：实测产物与复现要点

- 实测脚本与自编译目标位于分析机 `/tmp/srop_report/`（`analyze_layout.py` 验证尺寸/布局；`build_high.py` 生成高层链；`debug_run.py` 生成标签链并以 subprocess 运行；`run_experiment.py` 含错误信号断言与 pwntools `process` 矩阵）。这些是分析用临时文件，不在本仓库内；报告中的数字均可由第 7.1 节方法复现。
- 复现核心代码（标签法，amd64）：

```python
import sys
sys.path.insert(0, '<repo-root>')
from pwnlib.context import context
from pwnlib.elf import ELF
from pwnlib.rop.rop import ROP
from pwnlib.rop.srop import SigreturnFrame
from pwnlib import constants

context.clear(arch='amd64')
e = ELF('/tmp/srop_report/targets/target_amd64')
BUF, MSG, MLEN = 0x403020, 0x402000, 22
r = ROP(e, base=BUF)
pop_x  = r.find_gadget(['pop rax', 'ret']).address
pop_di = r.find_gadget(['pop rdi', 'ret']).address
sysret = r.find_gadget(['syscall', 'ret']).address

f = SigreturnFrame()
f.rax, f.rdi, f.rsi, f.rdx, f.pc = constants.SYS_write, 1, MSG, MLEN, sysret
r.raw(pop_x); r.raw(constants.SYS_rt_sigreturn); r.raw(sysret); r.raw(f)
r.label('cont')
r.raw(pop_di); r.raw(0)
r.raw(pop_x);  r.raw(constants.SYS_exit)
r.raw(sysret)
f.sp = r.ref('cont')          # 关键：SP 指向真实续跑块，而非 len(frame) 启发值
open('chain.bin', 'wb').write(bytes(r))
```

  将 `chain.bin` 喂给“`read(0, BUF, 4096); lea rsp,[rip+BUF]; ret`”桩目标，预期输出 `HELLO-FROM-SROP-AMD64\n` 且退出码 0；去掉 `f.sp = r.ref('cont')`（改用高层 `r.call('write', [1, MSG, MLEN])`）则输出同样的字符串后以 `SIGSEGV`（139）结束。i386 对应把 `context.clear(arch='i386', kernel='amd64')`、`SYS_sigreturn=11`、`ebx/ecx/edx`、`pop eax/ebx` 与 `int 0x80; ret` 替换即可，结论一致。

---

*本报告仅为代码与运行行为分析，未修改仓库内任何源码；所有结论均以 `640ff72` 工作区代码和本机实测为准。*
