# ret2dlresolve 版本表与字长处理分析

- **分析对象**：`pwnlib/rop/ret2dlresolve.py`（pwntools `5.0.0dev`，当前分支 `task/728`），配合 `pwnlib/rop/rop.py`、`pwnlib/elf/elf.py`
- **分析问题**：在只提供 SYSV 哈希表（`DT_HASH`，无 `DT_GNU_HASH`）的目标上，dlresolve 相关路径如何解析版本表（`DT_VERSYM`）、32/64 位边界如何处理、触发条件、影响范围与兼容方案
- **运行环境（实证部分）**：x86-64，Ubuntu，glibc/ld.so `2.39`，gcc `13.3.0`，binutils `2.42`；本机无 32 位 multilib（无法链接 32 位测试程序）
- **证据约定**：
  - **【源码事实】**：可由仓库代码直接核对的结论，给出 `文件:行号`
  - **【本环境实证】**：在上述环境中实际编译/运行/解析得到的结果
  - **【无证据/推断】**：基于 ELF/glibc ABI 与现象的合理推断，未在本环境直接验证

---

## 1. 结论速览

1. **【源码事实】** 该模块从不读取哈希表（既不读 `DT_HASH` 也不读 `DT_GNU_HASH`）。哈希风格对它的输入只有间接影响：不同风格会改变动态段各表的加载地址，从而改变伪造结构的算术结果。因此代码中**不存在**针对 SYSV/GNU 哈希的分支判断。
2. **【本环境实证】** 在 glibc 2.39 的 x86-64 上，对 `--hash-style=sysv`、`gnu`、`both` 三种目标，pwntools 生成的 ret2dlresolve 载荷**都能成功解析出 `system` 并打印 `pwned`**。SYSV-only 目标没有表现出额外失败。
3. **【本环境实证】** 32 位（仓库自带 i386 目标）同样成功打印 `pwned`。
4. **【源码事实 + 实证】** 版本表项大小恒为 2 字节（`Elfxx_Half`），与字长无关；伪造符号对应的版本槽由 `versym + 2*index` 计算（`ret2dlresolve.py:330`）。本环境中该槽位于只读的零填充间隙页，实际字节为 `0x0000`，攻击者的可写载荷无法改写它，而 glibc 容忍该零值。
5. **【源码事实 + 实证】** 当目标缺少 `DT_VERSYM` 时，构造函数会抛**未捕获的 `TypeError`**（`None + int`），没有降级路径。这是 SYSV-only/极简老式目标最现实的健壮性缺口。
6. **【源码事实】** 32/64 位边界通过 `Elf32_Rel.size=1` 与 `Elf64_Rel.size=24` 这一技巧统一处理：32 位压栈的是字节偏移、64 位压栈的是重定位项索引；`r_info` 中符号索引的移位分别为 8 和 32。该处理与 ABI 一致。
7. **【无证据/推断】** 32 位 SYSV-only 目标、非 x86 架构（ARM/RISC-V 等）、以及更老/其他发行版 glibc 的行为，本环境无法直接验证（见第 9 节）。

---

## 2. 调用链与关键代码位置

- 载荷构造：`pwnlib/rop/ret2dlresolve.py`
  - `Ret2dlresolvePayload.__init__`（`:238`）读取四张动态表
  - `_build_structures`（`:283`）构造伪造的符号名 / `Elf_Sym` / `Elf_Rel`，并做版本槽可映射性检查
  - `_build_args`（`:349`）布置字符串与指针
- ROP 拼接：`pwnlib/rop/rop.py:1731` `ROP.ret2dlresolve()`，把 `reloc_index` 作为 `before=[reloc_index]` 压在 PLT 解析桩之前（`:1737-1741`）
- 动态表读取：`pwnlib/elf/elf.py:1755` `dynamic_value_by_tag()`，标签缺失返回 `None`
- 内存模型：`pwnlib/elf/elf.py:1427` `_populate_memory()`，基于 `PT_LOAD` 段构建 `intervaltree`，并用零页填充段间间隙（`_fill_gaps=True`，`:240`）

---

## 3. 源码事实：动态表与版本表解析

### 3.1 四张表的取得（`ret2dlresolve.py:241-244`）

```python
self.strtab = elf.dynamic_value_by_tag("DT_STRTAB") + self.elf_load_address_fixup
self.symtab = elf.dynamic_value_by_tag("DT_SYMTAB") + self.elf_load_address_fixup
self.jmprel = elf.dynamic_value_by_tag("DT_JMPREL") + self.elf_load_address_fixup
self.versym = elf.dynamic_value_by_tag("DT_VERSYM") + self.elf_load_address_fixup
```

- 四个值都直接做 `+ fixup`，**没有任何 `None` 判断**。`dynamic_value_by_tag` 在标签缺失时返回 `None`（`elf.py:1760-1765`）。
- 代码中没有任何 `DT_HASH` / `DT_GNU_HASH` 的引用（对该模块全量 grep 仅命中 `versym`/`VERSYM`，无 `hash`）。

### 3.2 伪造结构的算术（`ret2dlresolve.py:300-330`）

```python
index = align(ElfSym.size, symbol_end_addr - self.symtab) // ElfSym.size   # :306
sym_addr = self.symtab + ElfSym.size * index                                # :307
self.reloc_index = align(ElfRel.size, sym_end_addr - self.jmprel) // ElfRel.size  # :313
rel_addr = self.jmprel + self.reloc_index * ElfRel.size                     # :316
rel = ElfRel(r_offset=..., r_info=(index<<ELF_R_SYM_SHIFT)+rel_type)        # :317-318
ver_addr = self.versym + 2 * index                                          # :330
```

- `index` 同时被用作 **`.dynsym` 索引**与 **`.gnu.version` 索引**（`:306` 注释明确写 "index for both symtab and versym"）。这依赖 ABI 事实：`DT_VERSYM` 表与 `.dynsym` 一一对应，每项 2 字节。
- 版本槽地址 `ver_addr` 只用于**可映射性探测**，载荷本身**不包含**任何版本表数据（`fit({...})` 只放入符号名、`Elf_Sym`、`Elf_Rel`，`:324-328`）。

### 3.3 唯一的运行前检查（`ret2dlresolve.py:342-347`）

```python
if not self.elf.memory[ver_addr]:
    log.warn("Ret2dlresolve is likely impossible in this ELF ...")
    self.unreliable = True
```

- 这是**唯一**与版本表相关的保护，且只检查"地址是否落在 ELF 内存模型覆盖范围内"，**不检查**槽内字节、不检查哈希风格、不检查符号类型。
- `elf.memory` 含段间零填充间隙（`elf.py:1465-1479`），因此大量"并非真实段、只是同页/相邻间隙"的地址也会被判为可映射，使该检查偏宽松。

---

## 4. 字长差异（32 位 vs 64 位）

### 4.1 结构体布局（源码事实）

| 维度 | 32 位 | 64 位 | 代码位置 |
|---|---|---|---|
| `Elf_Sym.size` | 16 | 24 | `:139` / `:174` |
| `Elf_Sym` 字段顺序 | name,value,size,info,other,shndx | name,**info,other,shndx**,value,size | `:148-154` / `:183-189` |
| `Elf_Rel.size`（类属性） | **1**（技巧值） | 24 | `:91` / `:113` |
| 重定位类型 | `Elf32_Rel`（无 addend） | `Elf64_Rel`，但 `__flat__` 追加 8 字节 0，实为 **RELA** | `:96-97` / `:118-119` |
| `r_info` 符号移位 | 8（`ELF32_R_SYM_SHIFT`） | 32（`ELF64_R_SYM_SHIFT`） | `:78-79` |
| 重定位类型常量 | 硬编码 `rel_type=7`（x86 `R_*_JUMP_SLOT`） | 同左 | `:317` |

### 4.2 `Elf32_Rel.size=1` 的偏移/索引统一技巧（源码事实 + 实证）

`ret2dlresolve.py:311-313` 注释："It seems to be treated as an index in 64b and as an offset in 32b. That's why Elf32_Rel.size = 1"。

- **32 位**：`ElfRel.size=1`，于是 `reloc_index = align(1, ...)//1 = 字节差`，`rel_addr = jmprel + reloc_index*1`。压栈值即**字节偏移**。
  - 【本环境实证】仓库 i386 目标 `reloc_index=0x2b84`，作为字节偏移直接压栈，利用成功。
  - 【本环境实证】真实 32 位 PLT 第二项 `push $0x8`（= 1 项 × 8 字节），印证压栈的是字节偏移。
- **64 位**：`ElfRel.size=24`，`reloc_index` 是**重定位项索引**，`rel_addr = jmprel + index*24`。
  - 【本环境实证】真实 x86-64 PLT 第二项 `push $0x1`（项索引，而非 24）；pwntools 同样压索引值（如 `0x30f`），利用成功，说明 ld.so 在内部按 24 缩放寻址。
  - 反证实验：把压栈值手工改成 `index*24`（字节偏移）后，程序从"可正常解析"变为在 ld.so 内部修复路径崩溃（双重缩放），佐证缩放由 ld.so 完成、压栈应为索引。

### 4.3 对齐边界差异（源码事实 + 实证）

- 32 位伪造 `Elf_Rel` 落 4 字节对齐（REL 项 8 字节，天然满足）。
- 【本环境实证】64 位 SYSV 目标的伪造 RELA 仅 **8 字节对齐**（实测 `rel_addr % 24 = 8`），而 GNU 目标为 24 对齐。原因是 SYSV 风格下 `DT_JMPREL` 本身地址模 24 为 8。x86-64 允许非对齐访问，且利用仍成功；但这是 SYSV 与 GNU 在算术结果上的一个可观测差异，在严格对齐架构上可能有风险（见第 9 节）。

### 4.4 字长门禁（源码事实）

`_build_structures` 仅接受 `context.bits in (32,64)`，否则 `log.error("Unsupported bits")`（`:285-294`）。

---

## 5. SYSV 哈希表目标的特殊性

### 5.1 哈希表本身不参与解析（源码事实）

ret2dlresolve 是"伪造结构"攻击，不经过动态链接器的符号哈希查找来定位伪造符号——它直接让 ld.so 按 `reloc_index → Elf_Rel → r_info 的符号索引 → Elf_Sym → st_name` 这条链读取受控内存。因此：

- 代码不区分 `DT_HASH` 与 `DT_GNU_HASH`；
- 对真实符号边界（SYSV 的 `nchain`、GNU hash 的 `symndx` 等）**没有任何检查或引用**。

### 5.2 三种哈希风格的实证对比（本环境实证，glibc 2.39 / x86-64）

用同一漏洞源码分别以 `--hash-style=sysv|gnu|both` 编译，采用 docstring 同款两阶段投递（首读 200 字节放 ROP，ROP 再 `read` 伪造结构到 `data_addr`）：

| 目标 | `DT_HASH` | `DT_GNU_HASH` | `reloc_index` | `unreliable` | 实际结果 |
|---|---|---|---|---|---|
| `v12_sysv` | 有 | 无 | `0x30e` | False | 打印 `pwned` |
| `v12_gnu` | 无 | 有 | `0x30f` | False | 打印 `pwned` |
| `v12_both` | 有 | 有 | `0x30d` | False | 打印 `pwned` |
| 仓库 `i386`（GNU） | 无 | 有 | `0x2b84`（字节偏移） | False | 打印 `pwned` |
| 仓库 `amd64`（GNU） | 无 | 有 | `0x15670` | **True** | SIGSEGV |

结论：在结构体被正确投递的前提下，**SYSV-only 与 GNU-only 的成功率没有差别**；哈希风格只改变表地址与派生索引。

### 5.3 版本表布局与符号"类型"（源码事实 + 实证）

- 版本表 `.gnu.version` 每项是 `Elfxx_Half`（**恒 2 字节，32/64 位相同**），与 `.dynsym` 等长、按相同索引对应。代码用固定 `2 * index`（`:330`），没有字长分支，这与 ABI 一致。
- 伪造 `Elf_Sym` 的 `st_info` 默认为 0（构造函数未传，`:308`），即类型 `STT_NOTYPE`、绑定 `STB_LOCAL`。代码**不显式设置符号类型**。【本环境实证】该默认值可被 ld.so 的 PLT 修复接受。
- 【本环境实证】伪造版本槽的实际内容：在 sysv/gnu/both 三个目标上读取槽内 2 字节均为 `b'\x00\x00'`，即版本索引 0（对应 `VER_NDX_LOCAL`，见系统头 `elf.h`）。
- 【本环境实证】这些槽不落在任何真实节或 `PT_LOAD` 数据区，而落在 `_fill_gaps` 生成的**只读零页间隙**（如 `0x400000-0x401000` 内的未用部分）。攻击者通过可写 `data_addr` 投递的载荷无法改写该槽，因此其值在本类布局下稳定为 0，而 glibc 2.39 容忍版本索引 0（利用成功即证明）。

### 5.4 为什么"间隙太大"会失败（仓库 amd64 案例，源码事实 + 实证）

仓库自带 amd64 目标的 `.bss` 与只读动态表相距很远，伪造索引高达 `87672`，版本槽 `0x42b046` 完全脱离任何已映射页：

- `elf.memory[ver_addr]` 为空 → `unreliable=True`（`:342-347`）；
- 【本环境实证】运行时确实 SIGSEGV。模块 docstring 的 doctest 对该二进制本就预期 `p.poll(True) == -SIGSEGV`（`:61-65`）。
- 这是**地址间隙/可映射性**问题，与哈希风格无关。

---

## 6. 触发条件汇总

| 情形 | 行为 | 证据等级 |
|---|---|---|
| 32 或 64 位、含 `DT_VERSYM`、版本槽可映射、结构体能正确投递 | 正常生成，常见可成功 | 源码事实 + 本环境实证 |
| 版本槽不可映射（只读表与可写区间隙过大） | `unreliable=True` + 警告，运行时大概率 SIGSEGV | 源码事实 + 实证（仓库 amd64） |
| 缺少 `DT_VERSYM` | 构造即抛未捕获 `TypeError: unsupported operand type(s) for +: 'NoneType' and 'int'` | 源码事实 + 本环境实证（模拟缺标签） |
| `context.bits` 非 32/64 | `log.error("Unsupported bits")` | 源码事实 |
| 非 x86 架构但仍用 `rel_type=7` | 类型值未必是目标架构的 `JUMP_SLOT`，代码无架构判断 | 源码事实（行为未实证） |
| PIE 且未设基址 | 警告；`r_offset` 改用相对地址（`:321-322`） | 源码事实 |

---

## 7. 影响范围

- **架构/字长**：仅实现 32/64 位两套结构；`rel_type=7` 与移位常量按 x86 编写，主要面向 i386/amd64。
- **哈希风格**：无差别。SYSV-only、GNU-only、both 在本环境 x86-64/glibc 2.39 上均可用，差别仅在派生地址/索引与 64 位 RELA 的对齐结果。
- **RELRO**：ret2dlresolve 依赖 Partial RELRO（GOT.PLT 可写）。Full RELRO/BIND_NOW 会使懒解析路径不可用；模块未对此做专门拦截。
- **PIE**：有专门的 `r_offset` 相对化处理，但注释自陈 "PIE is untested"（`:257`）。
- **测试覆盖**：仓库无独立单测，仅有 `ret2dlresolve.py` 顶部 docstring 的 i386/amd64 两个 doctest，且**两个自带二进制都是 GNU hash**——即 SYSV-only 路径在仓库自带测试中从未被覆盖。

---

## 8. 兼容/加固方案建议

按改动成本从小到大：

1. **补齐 `DT_VERSYM` 缺失的降级处理**（最现实的 SYSV/老式目标缺口）。在 `:244` 对 `None` 显式判断：缺版本表时将 `self.versym` 置 `None`，并在 `:330-347` 跳过版本槽检查（无版本表的链接器本就不做版本校验），避免 `TypeError` 直接崩溃。
2. **放宽/修正 `unreliable` 判定语义**。当前只判断"是否在 `intervaltree` 内"，而该树含只读零填充间隙，会把"只读但恰好同页"的地址误判为安全。可改为判断槽位是否位于**可写**段，或在文档中明确该标志只反映可映射性、不反映可写性或槽值。
3. **显式记录并（在严格对齐架构上）修正 64 位 RELA 对齐**。SYSV 目标可能得到仅 8 字节对齐的伪造 RELA；x86 容忍，但可在选 `data_addr`/补 padding 时强制 24 对齐以提升可移植性。
4. **架构参数化 `rel_type` 与移位**。把硬编码的 `7`、`ELF32/64_R_SYM_SHIFT` 与 ABI 绑定，避免在 ARM/RISC-V 等目标上误用 x86 常量。
5. **增加 SYSV-only 的回归测试**。在 `pwnlib/data/elf/ret2dlresolve/` 增加 `--hash-style=sysv`（及 `both`）的 i386/amd64 样例并接入 doctest/CI，填补当前只有 GNU hash 样例的覆盖空白。
6. **文档化两阶段投递前提**。实证中最常见的失败原因是把伪造结构随首读一起送入而未真正写入 `data_addr`（会表现为 ld.so 的 `R_TYPE == JMP_SLOT` 断言）。这属于使用方式而非模块缺陷，但值得在 docstring 强调"必须用一次独立写原语把 `payload` 写到 `data_addr`"。

---

## 9. 明确区分：事实 vs 尚无证据的结论

### 已被源码或本环境实证支持
- 模块不读哈希表、无 SYSV/GNU 分支（源码事实）。
- 版本表项恒 2 字节、`ver_addr = versym + 2*index`、载荷不含版本数据（源码事实）。
- 缺 `DT_VERSYM` 抛未捕获 `TypeError`（源码事实 + 模拟实证）。
- 32 位压字节偏移、64 位压项索引，由 `Elf_Rel.size` 1/24 统一（源码事实 + PLT/运行实证）。
- x86-64 glibc 2.39 上 sysv/gnu/both 三类目标均成功；32 位 GNU 目标成功（本环境实证）。
- 伪造版本槽在本环境布局下为只读零页中的 `0x0000`，且 glibc 2.39 容忍（本环境实证）。
- 64 位 SYSV 伪造 RELA 仅 8 字节对齐但 x86-64 仍可用（本环境实证）。
- 仓库 amd64 目标 `unreliable=True` 并崩溃，源于地址间隙而非哈希风格（本环境实证）。

### 尚无证据（推断，未在本环境验证）
- **32 位 SYSV-only 目标**的行为：本机缺 32 位 multilib，无法链接该类程序；仅验证了 32 位 GNU 目标。按代码无哈希分支的事实推断应一致，但未实证。
- **非 x86 架构**（ARM/AArch64/RISC-V/MIPS 等）：`rel_type=7` 等常量是否适用、严格对齐架构下非对齐 RELA 是否崩溃，均未验证。
- **其他 glibc 版本/发行版**对伪造版本槽 `0x0000`（`VER_NDX_LOCAL`）的容忍度：仅在 glibc 2.39 验证；更老或更严格的实现是否拒绝零版本索引未知。
- **槽值非零的布局**：本环境所有伪造版本槽都恰为零；若某布局把槽落到含非零垃圾数据的只读区，是否仍能解析，未验证。
- **ld.so 内部具体源码路径**（`_dl_fixup` 对版本索引的精确处理）：环境无法获取 glibc 源码，相关结论由运行行为、系统头常量与反汇编间接推断，未逐行核对源码。
- 真实世界中"SYSV-only 且完全不带 `DT_VERSYM`"二进制的普遍程度：现代 gcc 即使 `--hash-style=sysv` 仍会生成版本表；该缺口主要见于极老式或手工裁剪的工具链产物，未做样本统计。

---

## 附录：复现要点

- 测试程序与脚本均放在仓库外独立目录（`/tmp/dlr-build` 源码/二进制、`/tmp/dlr-scripts` 分析脚本，`python -I` 运行），与不受信下载物隔离。
- 三风格 64 位目标：`gcc vuln.c -fno-stack-protector -no-pie -fcf-protection=none -Wl,--hash-style={sysv,gnu,both}`。
- 正确投递姿势（同模块 docstring）：首读只放 ROP 链；ROP 中先 `read(0, dlresolve.data_addr)` 写入 `dlresolve.payload`，再 `rop.ret2dlresolve(dlresolve)`。
- 关键观测手段：`readelf -d/-S/-rW`、`objdump -d -j .plt`、运行时 `/proc/<pid>/maps`、core 文件解析 `NT_PRSTATUS/NT_SIGINFO`、strace 取 `si_code/si_addr`。
- 本环境踩坑记录（用于解释为何早期出现假阴性）：缺少 `unicorn` 时 pwntools 无法回填 `elf.plt`，ROP 会误用 GOT 地址导致跳到不可执行页；用单次大 `read` 把结构留在栈上而未写入 `data_addr` 时，ld.so 报 `R_TYPE == JMP_SLOT` 断言。两者均为测试方法问题，修正后三类哈希风格全部成功。
