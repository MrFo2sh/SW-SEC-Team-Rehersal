'use strict';
// elf.js — generate a minimal, valid x86-64 Linux ELF executable in pure Node (no toolchain).
// It prints the given lines and exits; `file` reports an ELF, and `strings` reveals every line.
// Used to serve a downloadable `admin_tool` with secrets (and a per-student flag appended) embedded.

const le32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0, 0); return b; };
const le64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n), 0); return b; };

function buildElf(lines) {
  const BASE = 0x400000;
  const EH = 64, PH = 56;
  const headers = EH + PH;            // 0x78
  const codeOff = headers;            // 0x78
  const codeLen = 36;                 // fixed (see below)
  const msgOff = codeOff + codeLen;   // 0x9c
  const msgVaddr = BASE + msgOff;
  const entry = BASE + codeOff;

  const msg = Buffer.from(lines.join('\n') + '\n', 'ascii');
  const filesz = msgOff + msg.length;

  // code: write(1, msg, len); exit(0)
  const code = Buffer.concat([
    Buffer.from([0xB8, 0x01, 0x00, 0x00, 0x00]),       // mov eax,1  (sys_write)
    Buffer.from([0xBF, 0x01, 0x00, 0x00, 0x00]),       // mov edi,1  (stdout)
    Buffer.from([0x48, 0xBE]), le64(msgVaddr),         // movabs rsi, msgVaddr
    Buffer.from([0xBA]), le32(msg.length),             // mov edx, msglen
    Buffer.from([0x0F, 0x05]),                         // syscall
    Buffer.from([0xB8, 0x3C, 0x00, 0x00, 0x00]),       // mov eax,60 (sys_exit)
    Buffer.from([0x31, 0xFF]),                         // xor edi,edi
    Buffer.from([0x0F, 0x05]),                         // syscall
  ]);
  if (code.length !== codeLen) throw new Error('code len ' + code.length);

  const eh = Buffer.alloc(EH);
  Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]).copy(eh, 0); // magic, ELF64, LSB, v1, SysV
  eh.writeUInt16LE(2, 16);    // e_type = ET_EXEC
  eh.writeUInt16LE(0x3e, 18); // e_machine = x86-64
  eh.writeUInt32LE(1, 20);    // e_version
  le64(entry).copy(eh, 24);   // e_entry
  le64(EH).copy(eh, 32);      // e_phoff = 64
  le64(0).copy(eh, 40);       // e_shoff
  eh.writeUInt32LE(0, 48);    // e_flags
  eh.writeUInt16LE(EH, 52);   // e_ehsize
  eh.writeUInt16LE(PH, 54);   // e_phentsize
  eh.writeUInt16LE(1, 56);    // e_phnum
  eh.writeUInt16LE(0, 58);    // e_shentsize
  eh.writeUInt16LE(0, 60);    // e_shnum
  eh.writeUInt16LE(0, 62);    // e_shstrndx

  const ph = Buffer.alloc(PH);
  ph.writeUInt32LE(1, 0);     // p_type = PT_LOAD
  ph.writeUInt32LE(5, 4);     // p_flags = R+X
  le64(0).copy(ph, 8);        // p_offset
  le64(BASE).copy(ph, 16);    // p_vaddr
  le64(BASE).copy(ph, 24);    // p_paddr
  le64(filesz).copy(ph, 32);  // p_filesz
  le64(filesz).copy(ph, 40);  // p_memsz
  le64(0x1000).copy(ph, 48);  // p_align

  return Buffer.concat([eh, ph, code, msg]);
}

module.exports = { buildElf };
