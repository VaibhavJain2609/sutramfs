// Deterministic, synthetic ext4 evidence for browser tests. Like the ext4
// integration corpus (sutram-ext4/tests/common/mod.rs), write the on-disk
// structures directly: no mkfs, mounted filesystem, or checked-in images.
// Each raw volume has one 64-block group and no journal or metadata checksums.
import { closeSync, mkdirSync, openSync, unlinkSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const BLOCK_SIZE = 4096;
const BLOCK_COUNT = 64;
const INODE_SIZE = 256;
const INODE_COUNT = 64;
const GDT_BLOCK = 1;
const BLOCK_BITMAP = 2;
const INODE_BITMAP = 3;
const INODE_TABLE = 4; // Occupies blocks 4–7.
const ROOT_BLOCK = 8;
const ROOT_INODE = 2;
const FIRST_FILE_INODE = 11;
const FIXED_TIME = 1_700_000_000;

// A one-page PDF with a real xref and distinct visible text for each payload.
function pdf(label) {
  const stream = `BT /F1 12 Tf 18 100 Td (${label}) Tj ET\n`;
  const objects = [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 240 144] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    `<< /Length ${stream.length} >>\nstream\n${stream}endstream`,
  ];
  let data = "%PDF-1.4\n";
  const offsets = objects.map((object, i) => {
    const offset = data.length;
    data += `${i + 1} 0 obj\n${object}\nendobj\n`;
    return `${String(offset).padStart(10, "0")} 00000 n \n`;
  });
  return Buffer.from(`${data}xref\n0 6\n0000000000 65535 f \n${offsets.join("")}trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n${data.length}\n%%EOF\n`, "ascii");
}

function buildImage(label, uuidSuffix, files) {
  const image = Buffer.alloc(BLOCK_SIZE * BLOCK_COUNT);
  const sb = 1024;
  const gdt = GDT_BLOCK * BLOCK_SIZE;
  const u16 = (offset, value) => image.writeUInt16LE(value, offset);
  const u32 = (offset, value) => image.writeUInt32LE(value, offset);
  const blocks = image.subarray(BLOCK_BITMAP * BLOCK_SIZE, (BLOCK_BITMAP + 1) * BLOCK_SIZE);
  const inodes = image.subarray(INODE_BITMAP * BLOCK_SIZE, (INODE_BITMAP + 1) * BLOCK_SIZE);
  const mark = (bitmap, bit) => { bitmap[bit >> 3] |= 1 << (bit % 8); };
  // Mark padding unavailable so neither bitmap advertises nonexistent space.
  blocks.fill(0xff, BLOCK_COUNT / 8);
  inodes.fill(0xff, INODE_COUNT / 8);
  for (let block = 0; block <= ROOT_BLOCK; block++) mark(blocks, block);
  for (let bit = 0; bit < FIRST_FILE_INODE - 1; bit++) mark(inodes, bit);

  const liveCount = files.filter((file) => !file.deleted).length;
  const freeBlocks = BLOCK_COUNT - (ROOT_BLOCK + 1) - liveCount;
  const freeInodes = INODE_COUNT - (FIRST_FILE_INODE - 1) - liveCount;
  u32(sb + 0x00, INODE_COUNT);
  u32(sb + 0x04, BLOCK_COUNT);
  u32(sb + 0x0c, freeBlocks);
  u32(sb + 0x10, freeInodes);
  u32(sb + 0x18, 2); // s_log_block_size: 1024 << 2
  u32(sb + 0x1c, 2); // s_log_cluster_size equals block size (no bigalloc)
  u32(sb + 0x20, BLOCK_SIZE * 8); // s_blocks_per_group (only the first group exists)
  u32(sb + 0x24, BLOCK_SIZE * 8); // s_clusters_per_group
  u32(sb + 0x28, INODE_COUNT); // s_inodes_per_group
  u32(sb + 0x30, FIXED_TIME); // s_wtime
  u16(sb + 0x38, 0xef53);
  u16(sb + 0x3a, 1); // clean
  u16(sb + 0x3c, 1); // errors: continue
  u32(sb + 0x4c, 1); // dynamic revision
  u32(sb + 0x54, FIRST_FILE_INODE);
  u16(sb + 0x58, INODE_SIZE);
  u32(sb + 0x60, 0x42); // incompat: EXTENTS | FILETYPE
  Buffer.from(`5a7e000000004000800000000000000${uuidSuffix}`, "hex").copy(image, sb + 0x68);
  image.write(label, sb + 0x78, 16, "ascii");
  u32(sb + 0x108, FIXED_TIME);

  u32(gdt + 0x00, BLOCK_BITMAP);
  u32(gdt + 0x04, INODE_BITMAP);
  u32(gdt + 0x08, INODE_TABLE);
  u16(gdt + 0x0c, freeBlocks);
  u16(gdt + 0x0e, freeInodes);
  u16(gdt + 0x10, 1); // One allocated directory (root).

  function inode(ino, blocks, mode, size, links, mtime, dtime = 0) {
    const off = INODE_TABLE * BLOCK_SIZE + (ino - 1) * INODE_SIZE;
    u16(off, mode);
    u32(off + 0x04, size);
    u32(off + 0x08, FIXED_TIME); // atime
    u32(off + 0x0c, FIXED_TIME); // ctime
    u32(off + 0x10, mtime);
    u32(off + 0x14, dtime);
    u16(off + 0x1a, links);
    u32(off + 0x1c, blocks.length * BLOCK_SIZE / 512); // i_blocks (sectors)
    u32(off + 0x20, 0x80000); // EXT4_EXTENTS_FL
    u32(off + 0x64, 1); // i_generation

    // Depth-zero extent root in i_block, with one extent per logical block.
    const extent = off + 0x28;
    u16(extent, 0xf30a);
    u16(extent + 2, blocks.length); // eh_entries
    u16(extent + 4, 4); // eh_max
    blocks.forEach((block, logical) => {
      const entry = extent + 12 + logical * 12;
      u32(entry, logical); // ee_block
      u16(entry + 4, 1); // ee_len
      u32(entry + 8, block); // ee_start_lo
    });
  }

  inode(ROOT_INODE, [ROOT_BLOCK], 0o40755, BLOCK_SIZE, 2, FIXED_TIME);
  const live = [{ ino: ROOT_INODE, name: ".", type: 2 }, { ino: ROOT_INODE, name: "..", type: 2 }];
  const deleted = [];
  const liveBlocks = new Map();
  for (const [i, file] of files.entries()) {
    const ino = FIRST_FILE_INODE + i;
    const block = ROOT_BLOCK + 1 + i;
    const data = Buffer.from(file.data);
    if (data.length > BLOCK_SIZE) throw new Error(`Fixture ${file.name} exceeds one block`);
    if (!file.deleted) {
      mark(inodes, ino - 1);
      mark(blocks, block);
      liveBlocks.set(file.name, block);
    }
    // A reallocated first block is still mapped by the deleted inode, but
    // recovery must skip it and return only the surviving tail in `block`.
    const reused = liveBlocks.get(file.overwrittenBy);
    if (file.overwrittenBy && (!file.deleted || reused === undefined)) {
      throw new Error(`Fixture ${file.name} needs an earlier live file as its overwrite`);
    }
    const extents = reused === undefined ? [block] : [reused, block];
    const size = (extents.length - 1) * BLOCK_SIZE + data.length;
    inode(ino, extents, 0o100644, size, file.deleted ? 0 : 1, file.mtime ?? FIXED_TIME, file.deleted ? FIXED_TIME + 60 : 0);
    data.copy(image, block * BLOCK_SIZE);
    (file.deleted ? deleted : live).push({ ino, name: file.name, type: 1 });
  }

  let pos = ROOT_BLOCK * BLOCK_SIZE;
  const end = pos + BLOCK_SIZE;
  function dirent({ ino, name, type }, lastLive = false) {
    const size = (8 + name.length + 3) & ~3;
    if (pos + size > end) throw new Error("Fixture root dirents exceed one block");
    u32(pos, ino);
    u16(pos + 4, lastLive ? end - pos : size);
    image[pos + 6] = name.length;
    image[pos + 7] = type;
    image.write(name, pos + 8, name.length, "ascii");
    pos += size;
  }
  // Deletion expands the last live record over the deleted directory
  // entries, whose stale names and inode pointers survive in its slack.
  live.forEach((entry, i) => dirent(entry, i === live.length - 1));
  deleted.forEach((entry) => dirent(entry));
  return image;
}

export function writeDiskImages(directory) {
  const dir = resolve(directory);
  const caseA = join(dir, "case-a.img");
  const caseB = join(dir, "case-b.img");
  const caseCollision = join(dir, "case-collision.img");
  const images = [
    [caseA, buildImage("CASE A", "1", [
      { name: "case-a-epoch.txt", data: "Case A epoch evidence.\n", mtime: 0 },
      { name: "case-a-live.pdf", data: pdf("Case A live document") },
      { name: "case-a-notes.txt", data: "Case A live notes.\n" },
      { name: "case-a-deleted-alpha.pdf", data: pdf("Case A deleted alpha"), deleted: true },
      { name: "case-a-deleted-bravo.pdf", data: pdf("Case A deleted bravo"), deleted: true },
      { name: "case-a-deleted-notes.txt", data: "Case A deleted notes.\n", deleted: true },
      {
        name: "case-a-deleted-partial.txt",
        data: "Case A surviving tail.\n".padEnd(BLOCK_SIZE, " "),
        deleted: true,
        overwrittenBy: "case-a-notes.txt",
      },
    ])],
    [caseB, buildImage("CASE B", "2", [
      { name: "case-b-notes.txt", data: "Case B evidence.\n" },
    ])],
    // Deleted names survive in directory slack next to a live file with the
    // same name, and two deleted files share one name. Reading by path cannot
    // reach those deleted rows; Recovery must read each by its record (FSS-665).
    [caseCollision, buildImage("CASE COLLISION", "3", [
      { name: "collision.pdf", data: pdf("Collision live document") },
      { name: "collision.pdf", data: pdf("Collision deleted shadow"), deleted: true },
      { name: "twin.pdf", data: pdf("Collision deleted twin one"), deleted: true },
      { name: "twin.pdf", data: pdf("Collision deleted twin two"), deleted: true },
      { name: "collision-unique.pdf", data: pdf("Collision deleted unique"), deleted: true },
    ])],
  ];
  mkdirSync(dir, { recursive: true });
  const created = [];
  try {
    for (const [path, image] of images) {
      const fd = openSync(path, "wx"); // Never overwrite existing evidence.
      created.push(path);
      try {
        writeFileSync(fd, image);
      } finally {
        closeSync(fd);
      }
    }
  } catch (error) {
    for (const path of created) unlinkSync(path);
    throw error;
  }
  return { caseA, caseB, caseCollision };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv.length !== 3) throw new Error("Usage: node disk-images.mjs <destination-dir>");
  console.log(JSON.stringify(writeDiskImages(process.argv[2])));
}
