/*
 * Shared ELF inspection used by all Phase 4 adapters.
 *
 * Symbols are always resolved from the object that is actually mapped. No
 * adapter stores or assumes a fixed symbol offset, so a new library build with
 * different offsets is handled by resolving again.
 */

#define _GNU_SOURCE
#include <fcntl.h>
#include <gelf.h>
#include <libelf.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "adapter.h"

static Elf *open_elf(const char *path, int *fd_out) {
    if (elf_version(EV_CURRENT) == EV_NONE) return NULL;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    Elf *elf = elf_begin(fd, ELF_C_READ, NULL);
    if (!elf) {
        close(fd);
        return NULL;
    }
    *fd_out = fd;
    return elf;
}

static void close_elf(Elf *elf, int fd) {
    if (elf) elf_end(elf);
    if (fd >= 0) close(fd);
}

static bool lookup_symbol(Elf *elf, const char *symbol, GElf_Sym *out) {
    Elf_Scn *scn = NULL;
    while ((scn = elf_nextscn(elf, scn)) != NULL) {
        GElf_Shdr shdr;
        if (!gelf_getshdr(scn, &shdr)) continue;
        if (shdr.sh_type != SHT_SYMTAB && shdr.sh_type != SHT_DYNSYM)
            continue;
        Elf_Data *data = elf_getdata(scn, NULL);
        if (!data) continue;
        int count = shdr.sh_entsize ? (int)(shdr.sh_size / shdr.sh_entsize) : 0;
        for (int i = 0; i < count; i++) {
            GElf_Sym sym;
            if (!gelf_getsym(data, i, &sym)) continue;
            const char *name = elf_strptr(elf, shdr.sh_link, sym.st_name);
            if (!name || strcmp(name, symbol) != 0) continue;
            unsigned type = GELF_ST_TYPE(sym.st_info);
            if (type != STT_FUNC && type != STT_GNU_IFUNC && type != STT_NOTYPE)
                continue;
            *out = sym;
            return true;
        }
    }
    return false;
}

size_t qf_symbol_offset(const char *path, const char *symbol) {
    int fd = -1;
    Elf *elf = open_elf(path, &fd);
    if (!elf) return 0;
    GElf_Sym sym;
    bool found = lookup_symbol(elf, symbol, &sym);
    close_elf(elf, fd);
    return found ? (size_t)sym.st_value : 0;
}

size_t qf_symbol_file_offset(const char *path, const char *symbol) {
    int fd = -1;
    Elf *elf = open_elf(path, &fd);
    if (!elf) return 0;

    GElf_Sym sym;
    if (!lookup_symbol(elf, symbol, &sym)) {
        close_elf(elf, fd);
        return 0;
    }

    size_t phnum = 0;
    if (elf_getphdrnum(elf, &phnum) == 0 && phnum > 0 && phnum <= 256) {
        for (size_t i = 0; i < phnum; i++) {
            GElf_Phdr phdr;
            if (!gelf_getphdr(elf, (int)i, &phdr)) break;
            if (phdr.p_type != PT_LOAD) continue;
            if (sym.st_value >= phdr.p_vaddr &&
                sym.st_value < phdr.p_vaddr + phdr.p_memsz) {
                size_t offset = (size_t)(phdr.p_offset +
                                         (sym.st_value - phdr.p_vaddr));
                close_elf(elf, fd);
                return offset;
            }
        }
    }
    close_elf(elf, fd);
    /* ET_DYN objects commonly use p_vaddr == p_offset for the text segment. */
    return (size_t)sym.st_value;
}

bool qf_elf_has_symbol(const char *path, const char *symbol) {
    int fd = -1;
    Elf *elf = open_elf(path, &fd);
    if (!elf) return false;
    GElf_Sym sym;
    bool found = lookup_symbol(elf, symbol, &sym);
    close_elf(elf, fd);
    return found;
}

bool qf_elf_has_section(const char *path, const char *section) {
    int fd = -1;
    Elf *elf = open_elf(path, &fd);
    if (!elf) return false;

    size_t shstrndx = 0;
    if (elf_getshdrstrndx(elf, &shstrndx) != 0) {
        close_elf(elf, fd);
        return false;
    }

    bool found = false;
    Elf_Scn *scn = NULL;
    while ((scn = elf_nextscn(elf, scn)) != NULL) {
        GElf_Shdr shdr;
        if (!gelf_getshdr(scn, &shdr)) continue;
        const char *name = elf_strptr(elf, shstrndx, shdr.sh_name);
        if (name && strcmp(name, section) == 0) {
            found = true;
            break;
        }
    }
    close_elf(elf, fd);
    return found;
}

bool qf_elf_contains_string(const char *path, const char *needle) {
    int fd = -1;
    Elf *elf = open_elf(path, &fd);
    if (!elf) return false;

    bool found = false;
    size_t needle_len = strlen(needle);
    Elf_Scn *scn = NULL;
    while ((scn = elf_nextscn(elf, scn)) != NULL) {
        GElf_Shdr shdr;
        if (!gelf_getshdr(scn, &shdr)) continue;
        if (shdr.sh_type != SHT_PROGBITS && shdr.sh_type != SHT_STRTAB)
            continue;
        Elf_Data *data = elf_getdata(scn, NULL);
        if (!data || !data->d_buf || data->d_size < needle_len) continue;
        const char *base = (const char *)data->d_buf;
        size_t size = data->d_size;
        for (size_t i = 0; i + needle_len <= size; i++) {
            if (memcmp(base + i, needle, needle_len) == 0) {
                found = true;
                goto done;
            }
        }
    }

done:
    close_elf(elf, fd);
    return found;
}

bool qf_readlink_exe(int pid, char *out, size_t out_sz) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/exe", pid);
    ssize_t len = readlink(path, out, out_sz - 1);
    if (len <= 0) return false;
    out[len] = '\0';
    return true;
}
