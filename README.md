# WhalePE Parser

一个用纯 C 从零手写的 Windows PE 文件解析器，不依赖任何 PE 解析库和 Windows API，直接按文件字节把 PE 结构读出来。

这是学逆向工程时写的练手项目：想弄明白 `dumpbin /headers`、`dumpbin /imports` 里的那些信息到底是怎么从文件里算出来的。目前支持 32 位（PE32）和 64 位（PE32+）可执行文件。

## 功能

- **DOS 头**：`e_magic`（MZ）、`e_lfanew`
- **NT 头**：`Signature`、`Machine`、`Magic`、节数量、`AddressOfEntryPoint`、`ImageBase`、`SectionAlignment`、`FileAlignment`
- **节表**：每个节的名称、RVA、虚拟大小、文件偏移、原始大小、属性位（可读 / 可写 / 可执行 / 可丢弃 / 重定位）
- **导入表**：遍历每个 DLL，打印 DLL 名、函数数量、函数名和 thunk 值；支持序号导入（没有函数名时显示为 `#410` 这种形式）

## 使用方法

1. 用 Visual Studio 打开 `PeAnalysis.slnx`（工程文件是 `PeAnalysis/PeAnalysis.vcxproj`），按 F5 编译运行；
   或者在 "Developer Command Prompt for VS" 里进入 `PeAnalysis` 目录（`main.c` 所在目录）手动编译：

   ```
   cl /W4 /nologo /Fe:PeAnalysis.exe main.c
   ```

   注意：在 VS 里按 F5 不会带命令行参数，需要在「项目属性 → 调试 → 命令参数」里填上要解析的文件路径。

2. 在命令行里把要分析的 PE 文件路径作为参数传进去（路径有空格要加引号）：

   ```
   PeAnalysis.exe C:\Windows\SysWOW64\notepad.exe
   ```

   也可以把输出重定向到文本文件保存：

   ```
   PeAnalysis.exe ..\MyCrackMe.exe > out.txt
   ```

3. 输出示例（64 位样本，有删减）：

```
---------------------------------------[2. NT Headers ]----------------------------------
Signature(PE头):          0x00004550(PE\0\0)
Machine(运行平台):         0x8664
Magic(位数):            0x020B(PE32+ \ 64位程序)
节的数量:       6

[Optional Header 关键信息]
ImageBase(加载基址): 0x0000000140000000
AddressOfEntryPoint:      0x000014F0(入口点RVA)
文件中对齐(H):        0200
内存中对齐(H):        1000

---------------------------------------[4.  Import Table 导入表]----------------------------------
[DLL 0] USER32.dll (使用了1个函数)
      ->MessageBoxA                              (IAT地址:0x0000000000003B98)
```

## 解析原理

### 1. 整体结构

PE 文件可以分成「头 → 节表 → 节数据」三部分，解析时一路顺着偏移读下去：

```
DOS 头（固定 64 字节，0x3C 处是 e_lfanew）
  └─ NT 头起点 = e_lfanew
       ├─ Signature（4 字节，PE\0\0）
       ├─ File Header（20 字节，含 Machine、节数量等）
       ├─ Optional Header（PE32 通常是 0xE0 字节，PE32+ 通常是 0xF0 字节）
       │    └─ 数据目录表（导入表、导出表的 RVA 和大小就存在这里）
       └─ 节表（紧跟在 Optional Header 后面，每项 40 字节）
            └─ 每一项描述一个节的名字、RVA、文件偏移、大小、权限
```

几个偏移不是固定的，都要先读 `e_lfanew` 再相加：`Machine` 在 `e_lfanew + 0x04`，节数量在 `+0x06`，Optional Header 大小在 `+0x14`，`Magic` 在 `+0x18`，入口点在 `+0x28`，节表起点是 `e_lfanew + 0x18 + SizeOfOptionalHeader`。

PE32 和 PE32+ 的可选头字段大小不同，代码里靠 `Magic`（`0x010B` 是 PE32，`0x020B` 是 PE32+）选偏移：

| 字段 | PE32 | PE32+ |
| --- | --- | --- |
| ImageBase | 4 字节，`e_lfanew + 0x34` | 8 字节，`e_lfanew + 0x30` |
| NumberOfRvaAndSizes | `e_lfanew + 0x74` | `e_lfanew + 0x84` |
| 数据目录起点 | `e_lfanew + 0x78` | `e_lfanew + 0x88` |
| 导入表目录项 | `e_lfanew + 0x80` | `e_lfanew + 0x90` |

### 2. RVA 转文件偏移

PE 里很多地址字段存的不是文件里的位置，而是 **RVA**（相对虚拟地址，相对于 `ImageBase` 的偏移）。数据在内存里按 `SectionAlignment`（通常是 `0x1000`）对齐，在文件里按 `FileAlignment`（通常是 `0x200`）对齐，两套坐标系不一样，所以拿着一个 RVA 去读文件之前必须先换算成文件偏移：

```
文件偏移 = RVA - 节的 VirtualAddress + 节的 PointerToRawData
```

前提是这个 RVA 落在这个节里（`VirtualAddress <= RVA < VirtualAddress + SizeOfRawData`）。

代码里的做法是遍历节表，找到命中的节后套公式：

```c
if ((rva - s->vrva < s->raw_size) && (rva >= s->vrva))
    return (rva - s->vrva) + s->raw_off;
```

举个例子：某节 `VirtualAddress = 0x1000`、`PointerToRawData = 0x400`，要读 `RVA = 0x1234` 处的内容：

```
文件偏移 = 0x1234 - 0x1000 + 0x400 = 0x634
```

### 3. 导入表

数据目录的第 2 项（下标 1）给出导入表的 RVA 和大小。导入表是一个 20 字节的 `IMAGE_IMPORT_DESCRIPTOR` 数组，每个描述符对应一个 DLL，最后一个用全 0 的 20 字节收尾：

| 偏移 | 字段 | 含义 |
| --- | --- | --- |
| 0 | OriginalFirstThunk | 导入查找表（ILT）的 RVA |
| 12 | Name | DLL 名字符串的 RVA |
| 16 | FirstThunk | 导入地址表（IAT）的 RVA |

`FirstThunk` 指向一个 thunk 数组：PE32 每项 4 字节，PE32+ 每项 8 字节，以 0 结尾。每一项代表一个导入函数：

- **最高位为 1**：序号导入，这一项没有函数名，低 16 位就是序号（所以 `0x8000019A` 对应 `#410`）；
- **最高位为 0**：这一项是一个 RVA，指向 `IMAGE_IMPORT_BY_NAME` 结构——前 2 字节是 hint（序号提示），后面是以 `\0` 结尾的函数名。

所以代码对导入表遍历了两次：第一次按 thunk 数组数出每个 DLL 有几个函数，第二次再逐个读出函数名或序号。`OriginalFirstThunk` 和 `FirstThunk` 在普通未绑定的 PE 里内容相同；按规范当 `OriginalFirstThunk` 为 0 时也应该用 `FirstThunk`，本项目的代码统一从 `FirstThunk` 读，因此这种情况能正常工作。

### 4. 节属性位

节表最后 4 字节 `Characteristics` 是按位解释的权限标记，代码里检查了这几位：

| 值 | 含义 |
| --- | --- |
| `0x40000000` | 可读 |
| `0x80000000` | 可写 |
| `0x20000000` | 可执行 |
| `0x00000020` | 含代码 |
| `0x02000000` | 可丢弃 |

比如 `.text` 常见的 `0x60000020` = 可读 + 可执行 + 含代码。

## 已知限制

- 没有对文件大小和偏移做完整的越界检查，损坏或构造过的 PE 可能让程序崩溃
- 只解析了导入表，未解析导出表、资源表、重定位表、延迟导入表
- `ftell` 返回 `long`，在 Windows 上最多只能处理 2 GB 的文件
- 读取名称时固定按 256 字节复制，未按实际长度截断
- 没有处理 bound import：如果文件里的 `FirstThunk` 已经被改写成绑定后的实际地址（而不是名字 RVA），读函数名会出错
- RVA 转换时只按 `SizeOfRawData` 判断是否落在节内，没有同时考虑 `VirtualSize`

## 项目结构

```
PeAnalysis.slnx                 Visual Studio 解决方案
README.md                       本文件
PeAnalysis/
├─ main.c                       全部源码
├─ PeAnalysis.vcxproj           Visual Studio 工程
└─ PeAnalysis.vcxproj.filters
```

测试用的 exe（`notepad.exe`、`MyCrackMe.exe` 等）只用于本地对照 `dumpbin` 验证，不放进仓库。

## 参考

- Microsoft PE Format 文档：https://learn.microsoft.com/en-us/windows/win32/debug/pe-format
- `dumpbin /headers`、`dumpbin /imports`（用于对照结果）
