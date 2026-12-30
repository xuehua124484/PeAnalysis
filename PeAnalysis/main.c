#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <stdint.h>                          //uint8_t  uint16_t   uint32_t   uint64_t
#include <stdlib.h>
#include <string.h>
#define MAX_NAME_LEN 256

uint8_t pe32;               //32位开关

typedef struct ImportFunc
{
	char name[MAX_NAME_LEN];      //函数名
	uint16_t ordinal;          //序号导入
	uint64_t RVA;                 //函数RVA
}ImportFunc;

typedef struct ImportDLL
{
	char name[MAX_NAME_LEN];    //函数名导入
	uint32_t func_s;            //函数数量

	ImportFunc* func;           //函数结构
}ImportDLL;

typedef struct Optional               //数据目录表
{
	uint32_t export_rva;              //导出表RVA和长度
	uint32_t export_size;             
	uint32_t import_rva;              //导入表RVA和长度
	uint32_t import_size;
	uint32_t reso_rva;                //资源表RVA和长度
	uint32_t reso_size;
}Optional;

typedef struct Section
{
	char     name[9];         //区块名
	uint32_t vsize;           //区块长度
	uint32_t vrva;            //区块RVA
	uint32_t raw_size;        //区块在内存中对齐的长度
	uint32_t raw_off;         //区块在文件中的偏移
	uint32_t chars;           //区块的属性
} Section;

typedef struct PEInfo
{
	uint8_t* buf;
	uint16_t dos_header;        //dos头
	uint32_t e_lfanew;          //到pe头偏移
	uint32_t pe_header;         //pe头
	uint16_t machine;           //运行平台
	uint16_t magic;             //程序位
	uint16_t quantity;          //节区数
	uint16_t optional;          //IMAGE_OPTIONAL_HEADER32结构长度
	uint32_t entry_rva;          //程序起始RVA
	uint64_t image_Base;        //程序建议装入地址
	uint32_t sec;               //内存中的对齐
	uint32_t file;              //文件中的对齐
	uint32_t dataSize;          //数据目录项数
	uint32_t dll_s;             //dll数量

	Optional* optal;            //将数据目录表结构挂上
	Section* sections;          //将区块表结构挂上
	ImportDLL* dlls;            //dll结构
}PEInfo;

static inline uint32_t rd32(uint8_t* buf, size_t off)                    //32位获取目标数值，用位运算转大端
{
	return buf[off]
		| ((uint32_t)buf[off + 1] << 8)
		| ((uint32_t)buf[off + 2] << 16)
		| ((uint32_t)buf[off + 3] << 24);
}

static inline uint64_t rd64(uint8_t* buf, size_t off)                    //64位获取目标数值，用位运算转大端
{
	if (pe32 == 1)
	{
		return rd32(buf, off);
	}
	return (uint64_t)buf[off]
		| ((uint64_t)buf[off + 1] << 8)
		| ((uint64_t)buf[off + 2] << 16)
		| ((uint64_t)buf[off + 3] << 24)
		| ((uint64_t)buf[off + 4] << 32)
		| ((uint64_t)buf[off + 5] << 40)
		| ((uint64_t)buf[off + 6] << 48)
		| ((uint64_t)buf[off + 7] << 56);
}

static inline uint16_t rd16(uint8_t* buf, size_t off)                    //16位获取目标数值，用位运算转大端
{
	return  ((uint16_t)buf[off]) | ((uint16_t)buf[off + 1] << 8);
}

void quan(uint32_t y)              //按位与得知属性  （用二进制位当开关的整数）
{
	uint32_t a, b, c, d, e;
	a = 0x00000020;            //包含代码
	b = 0x20000000;            //可执行
	c = 0x40000000;            //可读
	d = 0x80000000;            //可写
	e = 0x02000000;            //可被丢弃（重定位表）
	if (y & c) { printf("可读 "); }
	if (y & d) { printf("可写 "); }
	if (y & b) { printf("可执行 "); }
	if (y & a) { printf("含代码 "); }
	if (y & e) { printf("可被丢弃 "); }
	printf("\n");
}

void assign_value(PEInfo* ctx)
{
	ctx->dos_header = rd16(ctx->buf, 0x0);
	ctx->e_lfanew = rd32(ctx->buf, 0x3c);
	ctx->pe_header = rd32(ctx->buf, ctx->e_lfanew);
	ctx->machine = rd16(ctx->buf, ctx->e_lfanew + 0x4);
	ctx->quantity = rd16(ctx->buf, ctx->e_lfanew + 0x6);
	ctx->optional = rd16(ctx->buf, ctx->e_lfanew + 0x14);
	ctx->magic = rd16(ctx->buf, ctx->e_lfanew + 0x18);
	if (ctx->magic == 0x010B)
	{
		pe32 = 1;
	}
	ctx->entry_rva = rd32(ctx->buf, ctx->e_lfanew + 0x28);
	ctx->image_Base = rd64(ctx->buf, ctx->e_lfanew + 0x30 + (pe32 * 4));
	ctx->sec = rd32(ctx->buf, ctx->e_lfanew + 0x38);
	ctx->file = rd32(ctx->buf, ctx->e_lfanew + 0x3c);
	ctx->dataSize = rd32(ctx->buf, ctx->e_lfanew + 0x84 - (pe32 * 0x10));     //带32位判断“-(pe32 * 0x10)”

	ctx->optal->export_rva = rd32(ctx->buf, ctx->e_lfanew + 0x88 - (pe32 * 0x10));       
	ctx->optal->export_size = rd32(ctx->buf, ctx->e_lfanew + 0x8c - (pe32 * 0x10));
	ctx->optal->import_rva = rd32(ctx->buf, ctx->e_lfanew + 0x90 - (pe32 * 0x10));
	ctx->optal->import_size = rd32(ctx->buf, ctx->e_lfanew + 0x94 - (pe32 * 0x10));
	ctx->optal->reso_rva = rd32(ctx->buf, ctx->e_lfanew + 0x98 - (pe32 * 0x10));
	ctx->optal->reso_size = rd32(ctx->buf, ctx->e_lfanew + 0x9c - (pe32 * 0x10));
}

void secwatch(PEInfo* ctx)                            //获取区块表函数
{
	size_t o = 0;                                    //int o 改为 size_t o
	size_t off = ctx->e_lfanew + 0x18 + ctx->optional;      //将固定偏移计算好存放在off里
	for (int i = 0;i < ctx->quantity;i++)
	{
		Section* s = &ctx->sections[i];                //结构体指针指向结构体数组的第[i]个结构体
		memcpy(s->name, ctx->buf+off+o, 8);           //最初写法是ctx->buf[off],取出来的是一个 uint8_t 数值（0～255），不是地址。memcpy 会把这个数值当地址去读，直接非法访问内存
		s->name[8] = '\0';                          
		s->vsize = rd32(ctx->buf,off + o + 8);
		s->vrva = rd32(ctx->buf,off + o + 12);
		s->raw_size = rd32(ctx->buf,off + o + 16);
		s->raw_off = rd32(ctx->buf,off + o + 20);
		s->chars = rd32(ctx->buf,off + o + 36);
		o = o + 0x28;
	}
}

uint64_t rva_convert(uint64_t rva, PEInfo* ctx)            //RVA转物理偏移
{
 	uint64_t a = 0;
	for (int i = 0;i < ctx->quantity;i++)
	{
		Section* s = &ctx->sections[i];
		if ((rva - s->vrva < s->raw_size) && (rva >= s->vrva))
		{
			a = (rva - s->vrva) + s->raw_off;
			return a;
		}
	}
	printf("RVA转物理偏移出错！\n");
	exit(1);
}

void rva_handle(PEInfo* ctx)                    //导入表处理函数
{
	int cx = -1;
	uint32_t s[5] = {0};
	uint64_t fun_s = 0;
	uint64_t a = rva_convert(ctx->optal->import_rva, ctx);
	uint64_t b = 0;
	uint16_t fun_size[MAX_NAME_LEN] = {0};
	size_t o = 0;
	do                                            //获取dll总数，存放在cx内
	{
		for (int i = 0; i < 5;i++)
		{
			s[i] = rd32(ctx->buf, a + i*4 + o);
		}
		o = o + 20;
		cx++;
	} while ((s[0] | s[1] | s[2] | s[3] | s[4]) != 0);      //原本相加判断，可能溢出，改为按位或
	o = 16;

	ctx->dlls = malloc(cx * sizeof(ImportDLL));

	int off = 0;
	for (int i = 0;i < cx;i++)                    //获取每个dll用到的函数个数，依次存放在fun_size数组内
	{
		b = rd32(ctx->buf, a + o);              //指向FirstThunk
		b = rva_convert(b, ctx);
		do
		{
			fun_s = rd64(ctx->buf, b+off);
			off = off + 8 - (pe32 * 4);        //PE32每个是4字节
			fun_size[i]++;
		} while (fun_s != 0);
		fun_size[i] = fun_size[i] - 1;
		off = 0;
		o = o + 20;
	}
	o = 0;
	for (int i = 0;i < cx;i++)                  //循环申请动态内存空间
	{
		ImportDLL* sp = &ctx->dlls[i];
		sp->func = malloc(fun_size[i] * sizeof(ImportFunc));    //循环为每个dll内的func分配（函数个数*ImportFunc结构大小）的动态内存空间
	}
	
	ctx->dll_s = cx;
	off = 0;
	for (int i = 0;i < cx;i++)                      //上面得到的函数个数cx判断执行多少次
	{
		ImportDLL* sp = &ctx->dlls[i];               //结构体指针每次指向ctx—>dlls结构体数组中的第[i]个结构体
		b = rd32(ctx->buf, a + o + 12);             //o作为下一个函数的偏移
		b = rva_convert(b, ctx);                     
		memcpy(sp->name, ctx->buf + b, MAX_NAME_LEN);       //获取dll名的字符串

		b = rd32(ctx->buf, a + o + 16);
		b = rva_convert(b, ctx);
		for (int io = 0;io < fun_size[off];io++)        //第二层循环（每次执行(结构指针*s)指向的是上一层的dll结构）         
		{                                            //fun_size[]中依次存放着每个dll内的函数个数   （off作为计数器）
			ImportFunc* p = &sp->func[io];             //创建结构指针指向上一层*s指向的结构体数组中的第[i]个结构体
			p->RVA = rd64(ctx->buf, b + io * 8 - (pe32 * io * 4));
			if (p->RVA & (pe32 ? 0x80000000ULL : 0x8000000000000000ULL))          //判断是否为符号导入
			{
				p->ordinal = (uint16_t)(p->RVA & 0xFFFF);   
				sprintf(p->name, "#%u", p->ordinal);        //显示成 "#xxx" 
			}
			else
			{
				p->ordinal = 0;
				memcpy(p->name, ctx->buf + rva_convert(p->RVA, ctx) + 2, MAX_NAME_LEN);       //获取函数名字符串
			}  
		}
		sp->func_s = fun_size[off];                   
		off++;
		o = o + 20;
	}
	
}

int main(int argc, char* argv[])
{
	if (argc < 2) {
		printf("用法: %s <PE文件路径>\n\n",argv[0]);
		return 1;
	}

	PEInfo ctx = { 0 };
	FILE* fp;                                         //设置标准数据流指针
	if ((fp = fopen(argv[1], "rb")) == NULL)
	{
		printf("程序打开失败！请输入“文件名”\n");
		exit(EXIT_FAILURE);
	}
 	fseek(fp, 0, SEEK_END);                           //将指针指向文件末尾
	long sz = ftell(fp);                               //获取指针在文件中的位置，得到整个文件的大小(字节)
	fseek(fp, 0, SEEK_SET);                           //将文件指针指向起点

	ctx.buf = malloc(sz);

	size_t n = fread(ctx.buf, 1, sz, fp);            //将整个文件dump到堆上
	if (n != sz)
	{
		printf("申请内存空间异常！\n");
		return 1;
	}

	ctx.optal = malloc(sizeof(Optional));            //为Optional(数据目录表结构)申请动态内存空间。{刚刚这条语句在调用assign_value后面，出现了内存越界}

	assign_value(&ctx); 
	if (ctx.pe_header != 0x00004550)
	{
		printf("这不是一个有效的PE文件！\n");
		return 1;
	}
	ctx.sections = malloc(ctx.quantity * sizeof(Section));    //为Section(区块表结构)申请动态内存空间

	fclose(fp);

	secwatch(&ctx);
	rva_handle(&ctx);

	//开始输出
	unsigned char *p = NULL;
	printf("=======================================================================================================================\n");
	printf("                                        WhalePE Parser v1.0 - 雪花专属PE解析器                                           \n");
	printf("=======================================================================================================================\n");
	printf("\n---------------------------------------[1. DOS Headers]----------------------------------\n");
	p = (unsigned char*)&ctx.dos_header;
	printf("e_magic(DOS头):         0x%04X(%c%c)\n", ctx.dos_header,p[0],p[1]);
	
	printf("e_lfanew(到PE头偏移):    0x%08X\n\n", ctx.e_lfanew);
	printf("\n---------------------------------------[2. NT Headers ]----------------------------------\n");
	p = (unsigned char*)&(ctx.pe_header);
	printf("Signature(PE头):          0x%08X(%c%c\\%d\\%d)\n", ctx.pe_header, p[0], p[1], p[2], p[3]);
	printf("Machine(运行平台):         0x%04X\n", ctx.machine);
	printf("Magic(程序位):            0x%04X", ctx.magic);
	if (ctx.magic == 0x020B)
	{
		printf("(PE32+ \\ 64位程序)\n");
	}
	else if (ctx.magic == 0x010B)
	{
		printf("(PE32 \\ 32位程序)\n");
	}
	printf("节区（区块表）数量:       %d\n\n", ctx.quantity);

	printf("[Optional Header 关键信息]\n");
	printf("ImageBase(程序建议装入地址): 0x%016llX\n", ctx.image_Base);
	printf("AddressOfEntryPoint:      0x%08X(程序入口RVA)\n", ctx.entry_rva);
	printf("文件中节的对齐(H):        %04X\n", ctx.file);
	printf("内存中节的对齐(H):        %04X\n", ctx.sec);

	printf("\n---------------------------------------[3. Section Headers 节表]----------------------------------\n");
	printf("IDX    名称    虚拟地址(RVA)    虚拟大小      文件偏移       原始大小       权限\n");
	printf("----------------------------------------------------------------------------------------------------------------------\n");
	for (uint32_t i = 0;i < ctx.quantity;i++)
	{
		printf("[%2d]   ", i);
		printf("%-6s  ", ctx.sections[i].name);
		printf(" 0x%08X   ", ctx.sections[i].vrva);
		printf("  0x%08X   ", ctx.sections[i].raw_size);
		printf("  0x%08X   ", ctx.sections[i].raw_off);
		printf("  0x%08X   ", ctx.sections[i].vsize);
		printf("  0x%08X ", ctx.sections[i].chars);
		quan(ctx.sections[i].chars);
	}

	printf("\n---------------------------------------[4.  Import Table 导入表]----------------------------------\n");
	printf("----------------------------------解析完成！共有%d个节区，%d个外部依赖 DLL----------------------------\n",ctx.quantity,ctx.dll_s);
	for (uint32_t i = 0; i < ctx.dll_s;i++)
	{
		printf("[DLL%2d] %s (使用了%d个函数)\n", i,ctx.dlls[i].name,ctx.dlls[i].func_s);
		for (uint32_t ioi = 0;ioi < ctx.dlls[i].func_s;ioi++)
		{
			printf("      ->%-42s          (IAT地址:0x%016llX)\n", ctx.dlls[i].func[ioi].name, ctx.dlls[i].func[ioi].RVA);
		}
		printf("\n");
	}
	
	for (uint32_t i = 0;i < ctx.dll_s;i++)            //循环释放内存空间
	{
		ImportDLL* pdll = &ctx.dlls[i];
		free(pdll->func);
	}
	free(ctx.buf);
	free(ctx.sections);
	free(ctx.optal);
	free(ctx.dlls);
	return 0;
}
