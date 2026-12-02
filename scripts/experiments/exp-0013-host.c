/* exp-0013-host.c: the FatFs host writer of benchmark D (EXP-0013, ADR-0026).
 * It formats a sparse image and writes, appends to and deletes tagged files
 * on it, driven by a plain-text script on stdin; exp-0013-cards.py runs it
 * once per card. It writes only the image file named on its command line.
 *
 * Build (exp-0013-run.sh does this; FatFs R0.16 unpacked and configured in
 * FATFS/source, see that script):
 *   cc -O1 -Wall -Wextra -I FATFS/source -o HOST exp-0013-host.c \
 *      FATFS/source/ff.c FATFS/source/ffunicode.c FATFS/source/ffsystem.c
 *
 * Usage: HOST IMAGE [first|next] < script   (default first)
 *
 * One operation per line (blank lines and lines starting with '#' are skipped):
 *   MKFS <fat32|exfat> <size_mb> <cluster_bytes>
 *   CLOCK <YYYY-MM-DD HH:MM:SS>   what get_fattime returns from now on
 *   CLOCK ZERO                    get_fattime returns 0
 *   MKDIR <path>
 *   WRITE <path> <blocks> <tagname>    create; every 512-byte block is tagged
 *   APPEND <path> <blocks> <tagname>   open, seek to end, add tagged blocks
 *   DELETE <path>
 *   CHAIN <path>                       print the file's clusters, in order, and
 *                                      check them against the tagged content
 *
 * A tagged block is "TAG <card> <tagname> <block>" padded to 512 bytes with
 * '.', where <card> is the image's file name and block numbers continue
 * across APPENDs. Output (stdout): one "GEOM ..." line after MKFS, one
 * "CHAIN <path> <c1> <c2> ..." line per CHAIN, then "CHECK <path> <tag> ok"
 * (or "BAD <cluster>") saying whether those clusters hold exactly that file's
 * tagged blocks, in order, on the image. Any FatFs error is printed to
 * stderr and the exit status is non-zero.
 *
 * Two choices that the cards depend on, both deliberate:
 *  - In mode "first" (default), DELETE resets FatFs's "last allocated cluster" hint, so the next new
 *    file is placed in the lowest free cluster (first fit). Without the
 *    reset, a new file lands after the previous allocation and never reuses
 *    a just-freed run, which is what the overwrite scenarios need.
 *  - Every operation ends with FatFs having flushed its window (f_close,
 *    f_unlink and f_mkdir all sync), so CHAIN reads the FAT straight from the
 *    image file and sees the same bytes the card holds.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ff.h"
#include "diskio.h"

#define SS 512u
#define LINE_MAX_LEN 1024

static FILE *img;
static LBA_t sectors;
static DWORD clock_now;
static const char *card;
static FATFS fs;
static int is_exfat;
static int keep_hint; /* "next": keep FatFs's allocation hint across DELETE */

static DWORD fattime(int y, int mo, int d, int h, int mi, int s)
{
	return ((DWORD)(y - 1980) << 25) | ((DWORD)mo << 21) | ((DWORD)d << 16)
	       | ((DWORD)h << 11) | ((DWORD)mi << 5) | (DWORD)(s / 2);
}

/* Days in a month, Gregorian leap rule (years 1980 to 2107 are all that FAT can hold). */
static int month_days(int y, int mo)
{
	static const int days[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
	int leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
	return days[mo - 1] + (mo == 2 && leap);
}

DWORD get_fattime(void) { return clock_now; }
DSTATUS disk_initialize(BYTE p) { (void)p; return 0; }
DSTATUS disk_status(BYTE p) { (void)p; return 0; }
DRESULT disk_read(BYTE p, BYTE *b, LBA_t s, UINT c)
{
	(void)p;
	return fseek(img, (long)s * SS, SEEK_SET) || fread(b, SS, c, img) != c ? RES_ERROR : RES_OK;
}
DRESULT disk_write(BYTE p, const BYTE *b, LBA_t s, UINT c)
{
	(void)p;
	return fseek(img, (long)s * SS, SEEK_SET) || fwrite(b, SS, c, img) != c ? RES_ERROR : RES_OK;
}
DRESULT disk_ioctl(BYTE p, BYTE cmd, void *b)
{
	(void)p;
	switch (cmd) {
	case CTRL_SYNC: return fflush(img) ? RES_ERROR : RES_OK;
	case GET_SECTOR_COUNT: *(LBA_t *)b = sectors; return RES_OK;
	case GET_SECTOR_SIZE: *(WORD *)b = SS; return RES_OK;
	case GET_BLOCK_SIZE: *(DWORD *)b = 1; return RES_OK;
	}
	return RES_PARERR;
}

static void fail(int lineno, const char *op, const char *what, int r)
{
	fprintf(stderr, "exp-0013-host: line %d: %s: %s (FatFs result %d)\n", lineno, op, what, r);
	exit(1);
}

static void write_blocks(int lineno, const char *op, FIL *f, unsigned first, unsigned n, const char *tag)
{
	char blk[SS];
	UINT done;
	for (unsigned i = 0; i < n; i++) {
		memset(blk, '.', sizeof blk);
		int len = snprintf(blk, sizeof blk, "TAG %s %s %06u", card, tag, first + i);
		if (len < 0 || (unsigned)len >= sizeof blk) fail(lineno, op, "tag does not fit a block", 0);
		blk[len] = '.'; /* snprintf's terminating NUL becomes padding */
		FRESULT r = f_write(f, blk, SS, &done);
		if (r || done != SS) fail(lineno, op, "f_write", r ? (int)r : -1);
	}
}

static DWORD fat_entry(DWORD c)
{
	unsigned char b[4];
	if (fseek(img, (long)(fs.fatbase * SS + (LBA_t)c * 4), SEEK_SET) || fread(b, 1, 4, img) != 4) {
		fprintf(stderr, "exp-0013-host: cannot read the FAT entry of cluster %lu\n", (unsigned long)c);
		exit(1);
	}
	DWORD v = (DWORD)b[0] | (DWORD)b[1] << 8 | (DWORD)b[2] << 16 | (DWORD)b[3] << 24;
	return is_exfat ? v : (v & 0x0FFFFFFF);
}

/* True when every block of the file, found by walking its clusters on the
 * image, is exactly "TAG <card> <tag> <block number>" in order. tag is taken
 * from the first block; the caller compares it with the script's tagname. */
static int check_tags(const DWORD *cl, DWORD n, DWORD size, char *tag, size_t tagsz, DWORD *bad)
{
	/* got has one byte more than a block, always NUL: a block read from the card
	 * may hold no whitespace and no NUL, and sscanf must not run past it. */
	char want[SS], got[SS + 1], card_in[256], tag_in[256];
	unsigned num;
	DWORD blocks = size / SS, k = fs.csize;
	got[SS] = 0;
	if (!n || fseek(img, (long)((fs.database + (LBA_t)(cl[0] - 2) * k) * SS), SEEK_SET)
	    || fread(got, 1, SS, img) != SS) { *bad = n ? cl[0] : 0; return 0; }
	if (sscanf(got, "TAG %255s %255s %u", card_in, tag_in, &num) != 3 || strlen(tag_in) >= tagsz) { *bad = cl[0]; return 0; }
	strcpy(tag, tag_in);
	for (DWORD b = 0; b < blocks; b++) {
		DWORD c = cl[b / k];
		memset(want, '.', sizeof want);
		int len = snprintf(want, sizeof want, "TAG %s %s %06u", card, tag, (unsigned)b);
		want[len] = '.';
		if (fseek(img, (long)((fs.database + (LBA_t)(c - 2) * k + b % k) * SS), SEEK_SET)
		    || fread(got, 1, SS, img) != SS || memcmp(got, want, SS)) { *bad = c; return 0; }
	}
	return 1;
}

static void chain(int lineno, const char *path)
{
	FIL f;
	FRESULT r = f_open(&f, path, FA_READ);
	if (r) fail(lineno, "CHAIN", "f_open", r);
	DWORD size = (DWORD)f_size(&f);
	DWORD cbytes = (DWORD)fs.csize * SS;
	DWORD want = (size + cbytes - 1) / cbytes, c = f.obj.sclust, n = 0;
	DWORD *cl = malloc(sizeof(DWORD) * (fs.n_fatent + 1));
	if (!cl) fail(lineno, "CHAIN", "out of memory", 0);
	if (is_exfat && f.obj.stat == 2) {
		/* NoFatChain: the run is contiguous and the FAT holds nothing for it. */
		for (; n < want && c + n < fs.n_fatent; n++) cl[n] = c + n;
	} else {
		/* Bounded by the FAT's size so a damaged chain cannot loop forever. */
		while (c >= 2 && c < fs.n_fatent && n <= fs.n_fatent) {
			cl[n++] = c;
			c = fat_entry(c);
			if (is_exfat ? c >= 0xFFFFFFF8u : c >= 0x0FFFFFF8u) break;
		}
		if (n > fs.n_fatent) fail(lineno, "CHAIN", "chain does not end", 0);
	}
	printf("CHAIN %s", path);
	for (DWORD i = 0; i < n; i++) printf(" %lu", (unsigned long)cl[i]);
	printf("\n");
	char tag[256] = "?";
	DWORD bad = 0;
	int ok = n == want && check_tags(cl, n, size, tag, sizeof tag, &bad);
	if (ok) printf("CHECK %s %s ok\n", path, tag);
	else printf("CHECK %s %s BAD %lu\n", path, tag, (unsigned long)bad);
	free(cl);
	f_close(&f);
}

int main(int argc, char **argv)
{
	char line[LINE_MAX_LEN];
	int lineno = 0, mounted = 0;
	FRESULT r;
	if (argc == 3 && !strcmp(argv[2], "next")) keep_hint = 1;
	else if (!(argc == 2 || (argc == 3 && !strcmp(argv[2], "first")))) {
		fprintf(stderr, "usage: exp-0013-host IMAGE [first|next] < script\n");
		return 2;
	}
	card = strrchr(argv[1], '/') ? strrchr(argv[1], '/') + 1 : argv[1];

	while (fgets(line, sizeof line, stdin)) {
		char op[16], a[LINE_MAX_LEN], b[LINE_MAX_LEN], c[LINE_MAX_LEN];
		lineno++;
		line[strcspn(line, "\r\n")] = 0;
		if (line[0] == 0 || line[0] == '#') continue;
		a[0] = b[0] = c[0] = 0;
		int n = sscanf(line, "%15s %1023s %1023s %1023s", op, a, b, c);
		if (n < 1) continue;

		if (!strcmp(op, "CLOCK")) {
			int y, mo, d, h, mi, s;
			if (!strcmp(a, "ZERO") && n == 2) clock_now = 0;
			else if (sscanf(line, "CLOCK %d-%d-%d %d:%d:%d", &y, &mo, &d, &h, &mi, &s) == 6
			         && y >= 1980 && y <= 2107 && mo >= 1 && mo <= 12 && d >= 1 && d <= month_days(y, mo)
			         && h < 24 && mi < 60 && s < 60 && s % 2 == 0)
				clock_now = fattime(y, mo, d, h, mi, s);
			else fail(lineno, op, "bad clock (a real date from 1980 to 2107, seconds even)", 0);
		} else if (!strcmp(op, "MKFS")) {
			if (n != 4 || mounted) fail(lineno, op, "MKFS takes <fat32|exfat> <size_mb> <cluster_bytes> and comes once", 0);
			unsigned mb = (unsigned)strtoul(b, 0, 10), cl = (unsigned)strtoul(c, 0, 10);
			if (strcmp(a, "fat32") && strcmp(a, "exfat")) fail(lineno, op, "unknown filesystem", 0);
			if (!mb || !cl) fail(lineno, op, "bad size", 0);
			is_exfat = !strcmp(a, "exfat");
			sectors = (LBA_t)mb * 2048;
			img = fopen(argv[1], "w+b");
			if (!img || fseek(img, (long)sectors * SS - 1, SEEK_SET) || fputc(0, img) == EOF)
				fail(lineno, op, "cannot create the sparse image", 0);
			MKFS_PARM opt = { is_exfat ? FM_EXFAT : FM_FAT32, 1, 0, 0, cl };
			static BYTE work[4096];
			if ((r = f_mkfs("", &opt, work, sizeof work))) fail(lineno, op, "f_mkfs", r);
			if ((r = f_mount(&fs, "", 1))) fail(lineno, op, "f_mount", r);
			mounted = 1;
			printf("GEOM %s database %lu csize %u fatbase %lu n_fatent %lu\n", a,
			       (unsigned long)fs.database, (unsigned)fs.csize,
			       (unsigned long)fs.fatbase, (unsigned long)fs.n_fatent);
		} else if (!mounted) {
			fail(lineno, op, "no MKFS yet", 0);
		} else if (!strcmp(op, "MKDIR") && n == 2) {
			if ((r = f_mkdir(a))) fail(lineno, op, "f_mkdir", r);
		} else if ((!strcmp(op, "WRITE") || !strcmp(op, "APPEND")) && n == 4) {
			int append = op[0] == 'A';
			unsigned blocks = (unsigned)strtoul(b, 0, 10);
			FIL f;
			if (!blocks) fail(lineno, op, "zero blocks", 0);
			if ((r = f_open(&f, a, append ? (FA_WRITE | FA_OPEN_APPEND) : (FA_WRITE | FA_CREATE_NEW))))
				fail(lineno, op, "f_open", r);
			unsigned first = (unsigned)(f_size(&f) / SS);
			if (f_size(&f) % SS) fail(lineno, op, "file is not a whole number of blocks", 0);
			write_blocks(lineno, op, &f, first, blocks, c);
			if ((r = f_close(&f))) fail(lineno, op, "f_close", r);
		} else if (!strcmp(op, "DELETE") && n == 2) {
			if ((r = f_unlink(a))) fail(lineno, op, "f_unlink", r);
			if (!keep_hint) fs.last_clst = 0xFFFFFFFF; /* see the header: first fit for the next file */
		} else if (!strcmp(op, "CHAIN") && n == 2) {
			chain(lineno, a);
		} else {
			fail(lineno, op, "unknown or malformed operation", 0);
		}
	}
	if (!mounted) { fprintf(stderr, "exp-0013-host: empty script\n"); return 1; }
	f_unmount("");
	if (fclose(img)) { fprintf(stderr, "exp-0013-host: close failed\n"); return 1; }
	return 0;
}
