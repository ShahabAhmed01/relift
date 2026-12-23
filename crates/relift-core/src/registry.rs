//! Bounds-checked parser for Windows Registry hive files (`regf`).
//!
//! Parses the primary hive base block, validates its header checksum, walks
//! `hbin` allocations and `nk` key nodes from the root cell, follows
//! `lf`/`lh`/`li`/`ri` subkey lists, and decodes `vk` values (including
//! inline data, indirect large data, and common registry value types).
//!
//! The parser is read-only and defensive: malformed cells, cycles, free cells,
//! missing lists, and truncated payloads produce warnings and skip only the
//! affected branch. Key, value, and data-size limits bound memory on hostile or
//! heavily corrupted hives. No deleted-cell reconstruction is attempted here.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{Error, Result};
use crate::source::ReadOnlySource;
use crate::util::{filetime_to_iso, u16_le, u32_le, u64_le};

/// Upper bounds applied to caller-supplied parse options.
const MAX_KEYS_CAP: usize = 1_000_000;
const MAX_VALUES_PER_KEY_CAP: usize = 100_000;
const MAX_VALUE_BYTES_CAP: u64 = 16 * 1024 * 1024;
const MAX_WARNINGS: usize = 128;
const MAX_SUBKEY_LIST_DEPTH: u32 = 8;
const DIRECT_VALUE_DATA_MAX: u32 = 0x3FD8;
const LARGE_DATA_SEGMENT_MAX: u64 = 0x3FD8;
const MAX_LARGE_DATA_SEGMENTS: u64 = 65_536;

/// Limits for registry hive parsing. Values outside safe ranges are clamped.
#[derive(Debug, Clone, Copy)]
pub struct RegistryOptions {
    /// Maximum key nodes retained (root included).
    pub max_keys: usize,
    /// Maximum values decoded per key.
    pub max_values: usize,
    /// Maximum bytes retained per value payload.
    pub max_value_bytes: u64,
}

impl Default for RegistryOptions {
    fn default() -> Self {
        Self {
            max_keys: 10_000,
            max_values: 10_000,
            max_value_bytes: 64 * 1024,
        }
    }
}

impl RegistryOptions {
    fn normalized(self) -> Self {
        Self {
            max_keys: self.max_keys.clamp(1, MAX_KEYS_CAP),
            max_values: self.max_values.clamp(1, MAX_VALUES_PER_KEY_CAP),
            max_value_bytes: self.max_value_bytes.clamp(1, MAX_VALUE_BYTES_CAP),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegistryValue {
    pub name: String,
    pub value_type: u32,
    pub type_name: String,
    /// Declared payload size in bytes (without the inline-data flag).
    pub data_size: u32,
    /// True when the data was stored inline in the VK record's data offset.
    pub inline: bool,
    /// True when not all declared bytes were retained (limit or damage).
    pub truncated: bool,
    /// Decoded scalar or raw hex string. Strings and multi-strings are JSON
    /// strings/arrays, DWORD/QWORD are JSON integers, other data is hex.
    pub data: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegistryKey {
    /// Root-relative key path using `\` separators.
    pub path: String,
    pub name: String,
    pub flags: u16,
    pub timestamp_filetime: u64,
    pub timestamp: Option<String>,
    pub class_name: Option<String>,
    pub subkey_count: u32,
    pub value_count: u32,
    pub values: Vec<RegistryValue>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegistryHive {
    pub hive_name: String,
    pub major_version: u32,
    pub minor_version: u32,
    pub file_type: u32,
    pub file_format: u32,
    pub sequence1: u32,
    pub sequence2: u32,
    pub sequences_match: bool,
    pub last_written_filetime: u64,
    pub last_written: Option<String>,
    pub checksum_valid: bool,
    pub checksum_stored: u32,
    pub checksum_calculated: u32,
    pub root_cell_offset: u32,
    pub hbins_size: u32,
    pub keys: Vec<RegistryKey>,
    pub warnings: Vec<String>,
}

impl RegistryHive {
    pub fn value_count(&self) -> usize {
        self.keys.iter().map(|key| key.values.len()).sum()
    }
}

/// Parse a primary registry hive at `offset` within a bounded window.
///
/// `length` is the maximum number of bytes from `offset` available to the
/// parser (clamped to the source length). A valid hive base block is 4096
/// bytes; a truncated base block is an error. Truncated hive bins after the
/// base block are reported as warnings.
pub fn parse(
    source: &dyn ReadOnlySource,
    offset: u64,
    length: u64,
    options: RegistryOptions,
) -> Result<RegistryHive> {
    let options = options.normalized();
    let source_len = source.len();
    if offset > source_len {
        return Err(Error::invalid(format!(
            "registry offset {offset} is beyond the end of the source ({source_len} bytes)"
        )));
    }
    let window_len = length.min(source_len - offset);
    if window_len < 4096 {
        return Err(Error::corrupt(format!(
            "registry hive base block truncated: have {window_len} bytes, need 4096"
        )));
    }
    let limit = offset
        .checked_add(window_len)
        .ok_or_else(|| Error::corrupt("registry window overflow"))?;
    let header = source.read_vec(offset, 4096)?;
    if header.len() != 4096 || &header[0..4] != b"regf" {
        return Err(Error::invalid("missing REGF registry hive signature"));
    }

    let sequence1 = u32_le(&header, 0x04).unwrap_or(0);
    let sequence2 = u32_le(&header, 0x08).unwrap_or(0);
    let last_written_filetime = u64_le(&header, 0x0C).unwrap_or(0);
    let major_version = u32_le(&header, 0x14).unwrap_or(0);
    let minor_version = u32_le(&header, 0x18).unwrap_or(0);
    let file_type = u32_le(&header, 0x1C).unwrap_or(0);
    let file_format = u32_le(&header, 0x20).unwrap_or(0);
    let root_cell_offset = u32_le(&header, 0x24).unwrap_or(0);
    let hbins_size = u32_le(&header, 0x28).unwrap_or(0);
    let hive_name = crate::util::utf16le_to_string(&header[0x30..0x70]);

    let checksum_stored = u32_le(&header, 0x1FC).unwrap_or(0);
    let checksum_calculated = header_checksum(&header);
    let checksum_valid = checksum_stored == checksum_calculated;
    let sequences_match = sequence1 == sequence2;

    if file_type != 0 {
        return Err(Error::unsupported(format!(
            "registry file type {file_type} is not a primary hive"
        )));
    }

    let mut warnings = Vec::new();
    if !checksum_valid {
        push_warning(
            &mut warnings,
            format!(
                "registry header checksum mismatch: stored {checksum_stored:#010x}, calculated {checksum_calculated:#010x}"
            ),
        );
    }
    if !sequences_match {
        push_warning(
            &mut warnings,
            format!(
                "registry sequence numbers differ ({sequence1} vs {sequence2}); hive may be mid-update"
            ),
        );
    }
    if major_version != 1 {
        push_warning(
            &mut warnings,
            format!("unexpected registry major format version {major_version}"),
        );
    }
    if file_format != 1 {
        push_warning(
            &mut warnings,
            format!("registry file format is {file_format}, expected 1 (direct memory load)"),
        );
    }
    if hbins_size == 0 {
        return Err(Error::corrupt("registry hive declares zero hive-bin bytes"));
    }

    let hbins_abs = offset
        .checked_add(4096)
        .ok_or_else(|| Error::corrupt("registry hive-bin offset overflow"))?;
    let available_bins = limit - hbins_abs;
    if u64::from(hbins_size) > available_bins {
        push_warning(
            &mut warnings,
            format!(
                "registry hive bins truncated: header declares {hbins_size} bytes, window has {available_bins}"
            ),
        );
    }
    let effective_bins = u64::from(hbins_size).min(available_bins);

    let mut hbins = Vec::new();
    let mut position = 0u64;
    while position < effective_bins {
        if position + 32 > effective_bins {
            push_warning(
                &mut warnings,
                format!("registry hbin header truncated at relative offset {position:#x}"),
            );
            break;
        }
        let abs = hbins_abs + position;
        let bin_header = source.read_vec(abs, 32)?;
        if bin_header.len() != 32 || &bin_header[0..4] != b"hbin" {
            if position == 0 {
                return Err(Error::corrupt("registry hive has no valid hbin header"));
            }
            push_warning(
                &mut warnings,
                format!("invalid hbin signature at relative offset {position:#x}; later bins skipped"),
            );
            break;
        }
        let declared_offset = u32_le(&bin_header, 0x04).unwrap_or(0);
        let bin_size = u32_le(&bin_header, 0x08).unwrap_or(0);
        if bin_size < 4096 || bin_size % 4096 != 0 {
            if position == 0 {
                return Err(Error::corrupt(format!(
                    "invalid first hbin size {bin_size}"
                )));
            }
            push_warning(
                &mut warnings,
                format!(
                    "invalid hbin size {bin_size} at relative offset {position:#x}; later bins skipped"
                ),
            );
            break;
        }
        if u64::from(declared_offset) != position {
            push_warning(
                &mut warnings,
                format!(
                    "hbin offset field {declared_offset:#x} does not match position {position:#x}"
                ),
            );
        }
        let bin_end = position.saturating_add(u64::from(bin_size));
        let effective_end = bin_end.min(effective_bins);
        hbins.push(Hbin {
            start: position,
            end: effective_end,
        });
        if bin_end > effective_bins {
            break;
        }
        position = bin_end;
    }
    if hbins.is_empty() {
        return Err(Error::corrupt("registry hive contains no readable hbin"));
    }

    let reader = HiveReader {
        source,
        hbins_abs,
        limit,
        hbins,
        options,
    };

    let root_rel = root_cell_offset;
    let mut keys = Vec::new();
    let mut visited = HashSet::new();
    let mut stack: Vec<(u32, String)> = vec![(root_rel, String::new())];
    while let Some((rel, parent_path)) = stack.pop() {
        if keys.len() >= reader.options.max_keys {
            push_warning(
                &mut warnings,
                format!(
                    "registry key limit {} reached; remaining keys not walked",
                    reader.options.max_keys
                ),
            );
            break;
        }
        if !visited.insert(rel) {
            push_warning(
                &mut warnings,
                format!("registry key cycle detected at cell offset {rel:#x}"),
            );
            continue;
        }
        let Some(parsed) = reader.parse_key(rel, &parent_path, &mut warnings)? else {
            continue;
        };
        let path = parsed.key.path.clone();
        let subkey_count = parsed.key.subkey_count;
        let list_offset = parsed.subkey_list_offset;
        let remaining_slots = reader
            .options
            .max_keys
            .saturating_sub(keys.len() + stack.len() + 1);
        let mut children = Vec::new();
        if subkey_count > 0 && list_offset != u32::MAX {
            let mut seen_lists = HashSet::new();
            reader.collect_subkeys(
                list_offset,
                0,
                &mut children,
                remaining_slots,
                0,
                &mut seen_lists,
                &mut warnings,
            )?;
            if children.len() < subkey_count as usize
                && children.len() < remaining_slots
            {
                push_warning(
                    &mut warnings,
                    format!(
                        "key {:?} declares {subkey_count} subkeys but the list yielded {}",
                        parsed.key.path,
                        children.len()
                    ),
                );
            }
            if children.len() < subkey_count as usize && children.len() >= remaining_slots {
                push_warning(
                    &mut warnings,
                    format!(
                        "registry key limit {} reached while expanding subkeys of {:?}",
                        reader.options.max_keys, parsed.key.path
                    ),
                );
            }
        } else if subkey_count > 0 {
            push_warning(
                &mut warnings,
                format!(
                    "key {:?} declares {subkey_count} subkeys without a subkey list",
                    parsed.key.path
                ),
            );
        }
        for child in children.into_iter().rev() {
            stack.push((child, path.clone()));
        }
        keys.push(parsed.key);
    }

    Ok(RegistryHive {
        hive_name,
        major_version,
        minor_version,
        file_type,
        file_format,
        sequence1,
        sequence2,
        sequences_match,
        last_written_filetime,
        last_written: filetime_to_iso(last_written_filetime),
        checksum_valid,
        checksum_stored,
        checksum_calculated,
        root_cell_offset,
        hbins_size,
        keys,
        warnings,
    })
}

fn header_checksum(header: &[u8]) -> u32 {
    let mut checksum = 0u32;
    for chunk in header[..508.min(header.len())].chunks_exact(4) {
        checksum ^= u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    match checksum {
        0 => 1,
        0xFFFF_FFFF => 0xFFFF_FFFE,
        other => other,
    }
}

fn push_warning(warnings: &mut Vec<String>, message: impl Into<String>) {
    if warnings.len() < MAX_WARNINGS {
        warnings.push(message.into());
    } else if warnings.len() == MAX_WARNINGS {
        warnings.push("additional registry warnings suppressed".to_string());
    }
}

#[derive(Debug, Clone, Copy)]
struct Hbin {
    start: u64,
    end: u64,
}

#[derive(Debug, Clone, Copy)]
struct Cell {
    payload_abs: u64,
    payload_len: u64,
}

struct ParsedKey {
    key: RegistryKey,
    subkey_list_offset: u32,
}

struct HiveReader<'a> {
    source: &'a dyn ReadOnlySource,
    hbins_abs: u64,
    limit: u64,
    hbins: Vec<Hbin>,
    options: RegistryOptions,
}

impl<'a> HiveReader<'a> {
    fn read_opt(&self, abs: u64, len: u64) -> Result<Option<Vec<u8>>> {
        if len == 0 {
            return Ok(Some(Vec::new()));
        }
        let Some(end) = abs.checked_add(len) else {
            return Ok(None);
        };
        if end > self.limit {
            return Ok(None);
        }
        let bytes = self.source.read_vec(abs, len)?;
        if bytes.len() as u64 != len {
            return Ok(None);
        }
        Ok(Some(bytes))
    }

    fn cell(&self, rel: u32) -> Result<Option<Cell>> {
        let rel = u64::from(rel);
        if rel % 8 != 0 {
            return Ok(None);
        }
        let Some(hbin) = self.hbins.iter().find(|hbin| {
            rel >= hbin.start.saturating_add(32)
                && rel.checked_add(4).is_some_and(|end| end <= hbin.end)
        }) else {
            return Ok(None);
        };
        let Some(abs) = self.hbins_abs.checked_add(rel) else {
            return Ok(None);
        };
        let Some(size_bytes) = self.read_opt(abs, 4)? else {
            return Ok(None);
        };
        let raw = i32::from_le_bytes([
            size_bytes[0],
            size_bytes[1],
            size_bytes[2],
            size_bytes[3],
        ]);
        if raw >= 0 {
            // Positive cell sizes are free/unallocated cells.
            return Ok(None);
        }
        let size = u64::from(raw.unsigned_abs());
        if size < 8 || size % 8 != 0 || rel.checked_add(size).is_none_or(|end| end > hbin.end) {
            return Ok(None);
        }
        let Some(payload_abs) = abs.checked_add(4) else {
            return Ok(None);
        };
        Ok(Some(Cell {
            payload_abs,
            payload_len: size - 4,
        }))
    }

    fn parse_key(
        &self,
        rel: u32,
        parent_path: &str,
        warnings: &mut Vec<String>,
    ) -> Result<Option<ParsedKey>> {
        let Some(cell) = self.cell(rel)? else {
            push_warning(
                warnings,
                format!("key reference at cell offset {rel:#x} is not an allocated cell"),
            );
            return Ok(None);
        };
        if cell.payload_len < 0x4C {
            push_warning(
                warnings,
                format!("key cell at offset {rel:#x} is shorter than the NK header"),
            );
            return Ok(None);
        }
        let Some(header) = self.read_opt(cell.payload_abs, 0x4C)? else {
            push_warning(
                warnings,
                format!("key cell at offset {rel:#x} extends past the parse window"),
            );
            return Ok(None);
        };
        if &header[0..2] != b"nk" {
            push_warning(
                warnings,
                format!("subkey reference at offset {rel:#x} is not an nk record"),
            );
            return Ok(None);
        }
        let flags = u16_le(&header, 0x02).unwrap_or(0);
        let timestamp_filetime = u64_le(&header, 0x04).unwrap_or(0);
        let subkey_count = u32_le(&header, 0x14).unwrap_or(0);
        let subkey_list_offset = u32_le(&header, 0x1C).unwrap_or(u32::MAX);
        let value_count = u32_le(&header, 0x24).unwrap_or(0);
        let value_list_offset = u32_le(&header, 0x28).unwrap_or(u32::MAX);
        let class_offset = u32_le(&header, 0x30).unwrap_or(u32::MAX);
        let name_len = usize::from(u16_le(&header, 0x48).unwrap_or(0));
        let class_len = usize::from(u16_le(&header, 0x4A).unwrap_or(0));

        let name_end = 0x4Cusize
            .checked_add(name_len)
            .ok_or_else(|| Error::corrupt("registry key name length overflow"))?;
        if name_len == 0 || name_end as u64 > cell.payload_len {
            push_warning(
                warnings,
                format!("key cell at offset {rel:#x} has an invalid or truncated name"),
            );
            return Ok(None);
        }
        let Some(name_bytes) = self.read_opt(cell.payload_abs + 0x4C, name_len as u64)? else {
            push_warning(
                warnings,
                format!("key name at offset {rel:#x} extends past the parse window"),
            );
            return Ok(None);
        };
        let name = decode_key_name(&name_bytes, flags & 0x0020 != 0);
        if name.is_empty() {
            push_warning(
                warnings,
                format!("key cell at offset {rel:#x} has an empty decoded name"),
            );
            return Ok(None);
        }
        let path = if parent_path.is_empty() {
            name.clone()
        } else {
            format!("{parent_path}\\{name}")
        };

        let class_name = if class_len > 0 && class_offset != u32::MAX {
            self.read_class_name(class_offset, class_len, warnings)?
        } else {
            None
        };

        let mut values = Vec::new();
        if value_count > 0 && value_list_offset != u32::MAX {
            if let Some(list_cell) = self.cell(value_list_offset)? {
                let capacity = list_cell.payload_len / 4;
                let limited = u64::from(value_count).min(capacity);
                let capped = limited.min(self.options.max_values as u64);
                if capped < u64::from(value_count) {
                    push_warning(
                        warnings,
                        format!(
                            "key {:?} value list limited to {capped} of {value_count} entries",
                            path
                        ),
                    );
                }
                let Some(offsets) = self.read_opt(list_cell.payload_abs, capped * 4)? else {
                    push_warning(
                        warnings,
                        format!("key {:?} value list is truncated", path),
                    );
                    return Ok(Some(ParsedKey {
                        key: RegistryKey {
                            path,
                            name,
                            flags,
                            timestamp_filetime,
                            timestamp: filetime_to_iso(timestamp_filetime),
                            class_name,
                            subkey_count,
                            value_count,
                            values,
                        },
                        subkey_list_offset,
                    }));
                };
                for (index, chunk) in offsets.chunks_exact(4).enumerate() {
                    let value_offset =
                        u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                    match self.parse_value(value_offset, &path, index, warnings)? {
                        Some(value) => values.push(value),
                        None => {}
                    }
                }
            } else {
                push_warning(
                    warnings,
                    format!(
                        "key {:?} references an invalid value list at {value_list_offset:#x}",
                        path
                    ),
                );
            }
        } else if value_count > 0 {
            push_warning(
                warnings,
                format!("key {path:?} declares {value_count} values without a value list"),
            );
        }

        Ok(Some(ParsedKey {
            key: RegistryKey {
                path,
                name,
                flags,
                timestamp_filetime,
                timestamp: filetime_to_iso(timestamp_filetime),
                class_name,
                subkey_count,
                value_count,
                values,
            },
            subkey_list_offset,
        }))
    }

    fn read_class_name(
        &self,
        class_offset: u32,
        class_len: usize,
        warnings: &mut Vec<String>,
    ) -> Result<Option<String>> {
        if class_len > 1024 * 1024 {
            push_warning(
                warnings,
                format!("class name at {class_offset:#x} exceeds the bounded class-name limit"),
            );
            return Ok(None);
        }
        let Some(cell) = self.cell(class_offset)? else {
            push_warning(
                warnings,
                format!("class name reference {class_offset:#x} is not an allocated cell"),
            );
            return Ok(None);
        };
        let take = (class_len as u64).min(cell.payload_len);
        let Some(bytes) = self.read_opt(cell.payload_abs, take)? else {
            return Ok(None);
        };
        let name = crate::util::utf16le_to_string(&bytes);
        if name.is_empty() {
            Ok(None)
        } else {
            Ok(Some(name))
        }
    }

    fn parse_value(
        &self,
        rel: u32,
        key_path: &str,
        index: usize,
        warnings: &mut Vec<String>,
    ) -> Result<Option<RegistryValue>> {
        let Some(cell) = self.cell(rel)? else {
            push_warning(
                warnings,
                format!(
                    "value {index} of key {key_path:?} at offset {rel:#x} is not an allocated cell"
                ),
            );
            return Ok(None);
        };
        if cell.payload_len < 0x14 {
            push_warning(
                warnings,
                format!("value {index} of key {key_path:?} is shorter than the VK header"),
            );
            return Ok(None);
        }
        let Some(header) = self.read_opt(cell.payload_abs, 0x14)? else {
            push_warning(
                warnings,
                format!("value {index} of key {key_path:?} extends past the parse window"),
            );
            return Ok(None);
        };
        if &header[0..2] != b"vk" {
            push_warning(
                warnings,
                format!(
                    "value reference at offset {rel:#x} for key {key_path:?} is not a vk record"
                ),
            );
            return Ok(None);
        }
        let name_len = usize::from(u16_le(&header, 0x02).unwrap_or(0));
        let data_size_raw = u32_le(&header, 0x04).unwrap_or(0);
        let data_offset = u32_le(&header, 0x08).unwrap_or(0);
        let value_type = u32_le(&header, 0x0C).unwrap_or(0);
        let flags = u16_le(&header, 0x10).unwrap_or(0);
        let name_total = 0x14usize
            .checked_add(name_len)
            .ok_or_else(|| Error::corrupt("registry value name length overflow"))?;
        if name_total as u64 > cell.payload_len {
            push_warning(
                warnings,
                format!("value {index} of key {key_path:?} has a truncated VK name"),
            );
            return Ok(None);
        }
        let name = if name_len == 0 {
            String::new()
        } else {
            let Some(name_bytes) =
                self.read_opt(cell.payload_abs + 0x14, name_len as u64)?
            else {
                push_warning(
                    warnings,
                    format!("value {index} of key {key_path:?} name extends past the parse window"),
                );
                return Ok(None);
            };
            decode_value_name(&name_bytes, flags & 0x0001 != 0)
        };

        let inline = data_size_raw & 0x8000_0000 != 0;
        let data_size = data_size_raw & 0x7FFF_FFFF;
        let max_bytes = self.options.max_value_bytes;
        let mut truncated = false;
        let bytes = if data_size == 0 {
            Vec::new()
        } else if inline {
            let stored = data_offset.to_le_bytes();
            let declared = data_size as u64;
            let take = declared.min(4).min(max_bytes);
            if declared > 4 {
                truncated = true;
                push_warning(
                    warnings,
                    format!(
                        "value {index} of key {key_path:?} has invalid inline size {declared}"
                    ),
                );
            }
            if take < declared {
                truncated = true;
            }
            stored[..take as usize].to_vec()
        } else if data_size <= DIRECT_VALUE_DATA_MAX {
            if let Some(data_cell) = self.cell(data_offset)? {
                let target = u64::from(data_size).min(max_bytes);
                if u64::from(data_size) > target || u64::from(data_size) > data_cell.payload_len {
                    truncated = true;
                }
                let take = target.min(data_cell.payload_len);
                let data = self.read_opt(data_cell.payload_abs, take)?;
                match data {
                    Some(data) => {
                        if (data.len() as u64) < u64::from(data_size) {
                            truncated = true;
                        }
                        data
                    }
                    None => {
                        truncated = true;
                        Vec::new()
                    }
                }
            } else {
                push_warning(
                    warnings,
                    format!(
                        "value {index} of key {key_path:?} data cell {data_offset:#x} is not allocated"
                    ),
                );
                truncated = true;
                Vec::new()
            }
        } else {
            let (bytes, was_truncated) = self.read_large_value(
                data_offset,
                u64::from(data_size),
                max_bytes,
                key_path,
                index,
                warnings,
            )?;
            truncated = was_truncated;
            bytes
        };
        if truncated && data_size > 0 {
            push_warning(
                warnings,
                format!(
                    "value {index} {:?} of key {key_path:?} data truncated (size {} bytes, cap {max_bytes})",
                    name, data_size
                ),
            );
        }
        let data = decode_value(value_type, &bytes);
        Ok(Some(RegistryValue {
            name,
            value_type,
            type_name: value_type_name(value_type),
            data_size,
            inline,
            truncated,
            data,
        }))
    }

    fn read_large_value(
        &self,
        data_offset: u32,
        declared: u64,
        max_bytes: u64,
        key_path: &str,
        index: usize,
        warnings: &mut Vec<String>,
    ) -> Result<(Vec<u8>, bool)> {
        let mut truncated = false;
        let Some(db_cell) = self.cell(data_offset)? else {
            push_warning(
                warnings,
                format!(
                    "value {index} of key {key_path:?} large-data cell {data_offset:#x} is not allocated"
                ),
            );
            return Ok((Vec::new(), true));
        };
        if db_cell.payload_len < 8 {
            push_warning(
                warnings,
                format!("value {index} of key {key_path:?} large-data cell is truncated"),
            );
            return Ok((Vec::new(), true));
        }
        let Some(db_header) = self.read_opt(db_cell.payload_abs, 8)? else {
            return Ok((Vec::new(), true));
        };
        if &db_header[0..2] != b"db" {
            push_warning(
                warnings,
                format!(
                    "value {index} of key {key_path:?} large-data cell is not a db record"
                ),
            );
            return Ok((Vec::new(), true));
        }
        let list_offset = u32_le(&db_header, 0x04).unwrap_or(0);
        let Some(list_cell) = self.cell(list_offset)? else {
            push_warning(
                warnings,
                format!(
                    "value {index} of key {key_path:?} large-data list {list_offset:#x} is not allocated"
                ),
            );
            return Ok((Vec::new(), true));
        };
        let list_bytes = list_cell
            .payload_len
            .min(MAX_LARGE_DATA_SEGMENTS.saturating_mul(4));
        let Some(list) = self.read_opt(list_cell.payload_abs, list_bytes)? else {
            return Ok((Vec::new(), true));
        };

        let target = declared.min(max_bytes);
        if target < declared {
            truncated = true;
        }
        let mut output = Vec::with_capacity(target as usize);
        let mut remaining = declared;
        for chunk in list.chunks_exact(4) {
            if output.len() as u64 >= target {
                break;
            }
            let segment_offset =
                u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let Some(segment_cell) = self.cell(segment_offset)? else {
                truncated = true;
                break;
            };
            let want = remaining
                .min(target - output.len() as u64)
                .min(LARGE_DATA_SEGMENT_MAX);
            let take = want.min(segment_cell.payload_len);
            if take == 0 {
                truncated = true;
                break;
            }
            let Some(segment) = self.read_opt(segment_cell.payload_abs, take)? else {
                truncated = true;
                break;
            };
            output.extend_from_slice(&segment);
            remaining -= segment.len() as u64;
            if (segment.len() as u64) < want {
                truncated = true;
                break;
            }
        }
        if remaining > 0 {
            truncated = true;
        }
        Ok((output, truncated))
    }

    fn collect_subkeys(
        &self,
        list_offset: u32,
        _declared: usize,
        out: &mut Vec<u32>,
        max_entries: usize,
        depth: u32,
        seen_lists: &mut HashSet<u32>,
        warnings: &mut Vec<String>,
    ) -> Result<()> {
        if out.len() >= max_entries || depth > MAX_SUBKEY_LIST_DEPTH {
            return Ok(());
        }
        if !seen_lists.insert(list_offset) {
            push_warning(
                warnings,
                format!("subkey list cycle detected at cell offset {list_offset:#x}"),
            );
            return Ok(());
        }
        let Some(cell) = self.cell(list_offset)? else {
            push_warning(
                warnings,
                format!("subkey list reference {list_offset:#x} is not an allocated cell"),
            );
            return Ok(());
        };
        if cell.payload_len < 4 {
            push_warning(
                warnings,
                format!("subkey list at {list_offset:#x} is shorter than its header"),
            );
            return Ok(());
        }
        let Some(header) = self.read_opt(cell.payload_abs, 4)? else {
            return Ok(());
        };
        let signature = &header[0..2];
        let list_count = usize::from(u16_le(&header, 2).unwrap_or(0));
        let entry_size: u64 = match signature {
            b"lf" | b"lh" => 8,
            b"li" | b"ri" => 4,
            _ => {
                push_warning(
                    warnings,
                    format!(
                        "subkey list at {list_offset:#x} has unsupported signature {:02x}{:02x}",
                        signature[0], signature[1]
                    ),
                );
                return Ok(());
            }
        };
        let capacity = (cell.payload_len - 4) / entry_size;
        let available_entries = (list_count as u64).min(capacity);
        let take = available_entries.min((max_entries.saturating_sub(out.len())) as u64);
        if take < list_count as u64 {
            push_warning(
                warnings,
                format!(
                    "subkey list at {list_offset:#x} truncated or capped: keeping {take} of {list_count} entries"
                ),
            );
        }
        if take == 0 {
            return Ok(());
        }
        let Some(entries) = self.read_opt(cell.payload_abs + 4, take * entry_size)? else {
            push_warning(
                warnings,
                format!("subkey list at {list_offset:#x} extends past the parse window"),
            );
            return Ok(());
        };
        if signature == b"ri" {
            for chunk in entries.chunks_exact(4) {
                if out.len() >= max_entries || depth >= MAX_SUBKEY_LIST_DEPTH {
                    break;
                }
                let nested = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                self.collect_subkeys(
                    nested,
                    0,
                    out,
                    max_entries,
                    depth + 1,
                    seen_lists,
                    warnings,
                )?;
            }
        } else {
            for chunk in entries.chunks_exact(entry_size as usize) {
                let offset = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                out.push(offset);
            }
        }
        Ok(())
    }
}

fn decode_key_name(bytes: &[u8], ascii: bool) -> String {
    let name = if ascii {
        bytes
            .iter()
            .take_while(|&&byte| byte != 0)
            .map(|&byte| char::from(byte))
            .collect::<String>()
    } else {
        decode_utf16le_nul(bytes)
    };
    name.trim_end_matches('\0').to_string()
}

fn decode_value_name(bytes: &[u8], ascii: bool) -> String {
    if ascii {
        bytes
            .iter()
            .take_while(|&&byte| byte != 0)
            .map(|&byte| char::from(byte))
            .collect()
    } else {
        decode_utf16le_nul(bytes)
    }
}

fn decode_utf16le_nul(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0 && *unit != 0xFFFF)
        .collect();
    String::from_utf16_lossy(&units)
}

fn decode_multi_sz(bytes: &[u8]) -> Vec<String> {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let mut strings = Vec::new();
    let mut current = Vec::new();
    for unit in units {
        if unit == 0 {
            if current.is_empty() {
                if !strings.is_empty() {
                    break;
                }
                continue;
            }
            strings.push(String::from_utf16_lossy(&current));
            current.clear();
        } else if unit != 0xFFFF {
            current.push(unit);
        }
    }
    if !current.is_empty() {
        strings.push(String::from_utf16_lossy(&current));
    }
    strings
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0F)]));
    }
    out
}

fn decode_value(value_type: u32, bytes: &[u8]) -> Value {
    match value_type {
        0x0000 => {
            if bytes.is_empty() {
                Value::Null
            } else {
                Value::String(hex_encode(bytes))
            }
        }
        0x0001 | 0x0002 | 0x0006 => Value::String(decode_utf16le_nul(bytes)),
        0x0003 | 0x0008 | 0x0009 | 0x000A => Value::String(hex_encode(bytes)),
        0x0004 if bytes.len() >= 4 => Value::from(u32::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3],
        ])),
        0x0005 if bytes.len() >= 4 => Value::from(u32::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3],
        ])),
        0x0007 => Value::Array(
            decode_multi_sz(bytes)
                .into_iter()
                .map(Value::String)
                .collect(),
        ),
        0x000B if bytes.len() >= 8 => Value::from(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ])),
        _ => Value::String(hex_encode(bytes)),
    }
}

fn value_type_name(value_type: u32) -> String {
    match value_type {
        0x0000 => "REG_NONE",
        0x0001 => "REG_SZ",
        0x0002 => "REG_EXPAND_SZ",
        0x0003 => "REG_BINARY",
        0x0004 => "REG_DWORD",
        0x0005 => "REG_DWORD_BIG_ENDIAN",
        0x0006 => "REG_LINK",
        0x0007 => "REG_MULTI_SZ",
        0x0008 => "REG_RESOURCE_LIST",
        0x0009 => "REG_FULL_RESOURCE_DESCRIPTOR",
        0x000A => "REG_RESOURCE_REQUIREMENTS_LIST",
        0x000B => "REG_QWORD",
        other => return format!("REG_UNKNOWN_0x{other:08X}"),
    }
    .to_string()
}

/// Summarize a parsed hive as compact JSON-like fields for artifact scanners.
pub fn summary_fields(hive: &RegistryHive) -> serde_json::Map<String, Value> {
    let mut fields = serde_json::Map::new();
    fields.insert("signature".into(), json!("regf"));
    fields.insert("hive_name".into(), json!(hive.hive_name));
    fields.insert(
        "version".into(),
        json!(format!("{}.{}", hive.major_version, hive.minor_version)),
    );
    fields.insert("checksum_valid".into(), json!(hive.checksum_valid));
    fields.insert("sequences_match".into(), json!(hive.sequences_match));
    fields.insert("key_count".into(), json!(hive.keys.len()));
    fields.insert("value_count".into(), json!(hive.value_count()));
    fields.insert("last_written".into(), json!(hive.last_written));
    fields.insert("keys".into(), serde_json::to_value(&hive.keys).unwrap_or(Value::Null));
    fields.insert(
        "warnings".into(),
        serde_json::to_value(&hive.warnings).unwrap_or(Value::Null),
    );
    fields
}

/// Deterministic minimal hive fixture shared by crate tests.
#[cfg(test)]
pub(crate) mod tests_support {
    use super::header_checksum;

    /// One 4096-byte base block plus one 4096-byte hbin holding a single
    /// root NK cell named `TEST` with no subkeys or values.
    pub(crate) fn minimal_hive() -> Vec<u8> {
        let mut hive = vec![0u8; 8192];
        {
            let h = &mut hive[..4096];
            h[0..4].copy_from_slice(b"regf");
            h[4..8].copy_from_slice(&1u32.to_le_bytes());
            h[8..12].copy_from_slice(&1u32.to_le_bytes());
            h[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
            h[0x18..0x1C].copy_from_slice(&5u32.to_le_bytes());
            h[0x20..0x24].copy_from_slice(&1u32.to_le_bytes());
            h[0x24..0x28].copy_from_slice(&0x20u32.to_le_bytes());
            h[0x28..0x2C].copy_from_slice(&4096u32.to_le_bytes());
            h[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes());
            for (index, unit) in "TEST".encode_utf16().enumerate() {
                let at = 0x30 + index * 2;
                h[at..at + 2].copy_from_slice(&unit.to_le_bytes());
            }
            let checksum = header_checksum(h);
            h[0x1FC..0x200].copy_from_slice(&checksum.to_le_bytes());
        }
        {
            let bin = &mut hive[4096..];
            bin[0..4].copy_from_slice(b"hbin");
            bin[8..12].copy_from_slice(&4096u32.to_le_bytes());
            let cell = &mut bin[0x20..];
            cell[0..4].copy_from_slice(&(-0x80i32).to_le_bytes());
            let body = &mut cell[4..];
            body[0..2].copy_from_slice(b"nk");
            body[0x02..0x04].copy_from_slice(&0x0020u16.to_le_bytes());
            body[0x10..0x14].copy_from_slice(&u32::MAX.to_le_bytes());
            body[0x1C..0x20].copy_from_slice(&u32::MAX.to_le_bytes());
            body[0x28..0x2C].copy_from_slice(&u32::MAX.to_le_bytes());
            body[0x30..0x34].copy_from_slice(&u32::MAX.to_le_bytes());
            body[0x48..0x4A].copy_from_slice(&4u16.to_le_bytes());
            body[0x4C..0x50].copy_from_slice(b"TEST");
        }
        hive
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    struct HiveBuilder {
        header: Vec<u8>,
        cells: Vec<u8>,
    }

    impl HiveBuilder {
        fn new() -> Self {
            Self {
                header: vec![0u8; 4096],
                cells: Vec::new(),
            }
        }

        fn add_cell(&mut self, body: &[u8]) -> u32 {
            let offset = 0x20 + self.cells.len() as u32;
            let total = (4 + body.len() + 7) & !7;
            let raw = -(total as i32);
            self.cells.extend_from_slice(&raw.to_le_bytes());
            self.cells.extend_from_slice(body);
            self.cells.resize(self.cells.len() + (total - 4 - body.len()), 0);
            offset
        }

        fn build(mut self, root_offset: u32) -> Vec<u8> {
            let required = (self.cells.len() + 0x20 + 4095) & !4095;
            let hbin_size = required.max(4096) as u32;
            self.header[0..4].copy_from_slice(b"regf");
            self.header[0x04..0x08].copy_from_slice(&7u32.to_le_bytes());
            self.header[0x08..0x0C].copy_from_slice(&7u32.to_le_bytes());
            self.header[0x0C..0x14].copy_from_slice(&133_485_408_000_000_000u64.to_le_bytes());
            self.header[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
            self.header[0x18..0x1C].copy_from_slice(&5u32.to_le_bytes());
            self.header[0x1C..0x20].copy_from_slice(&0u32.to_le_bytes());
            self.header[0x20..0x24].copy_from_slice(&1u32.to_le_bytes());
            self.header[0x24..0x28].copy_from_slice(&root_offset.to_le_bytes());
            self.header[0x28..0x2C].copy_from_slice(&hbin_size.to_le_bytes());
            self.header[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes());
            let name: Vec<u16> = "SYSTEM\0".encode_utf16().collect();
            for (index, unit) in name.iter().enumerate() {
                let at = 0x30 + index * 2;
                self.header[at..at + 2].copy_from_slice(&unit.to_le_bytes());
            }
            let checksum = header_checksum(&self.header);
            self.header[0x1FC..0x200].copy_from_slice(&checksum.to_le_bytes());

            let mut hive = self.header;
            hive.extend_from_slice(b"hbin");
            hive.extend_from_slice(&0u32.to_le_bytes());
            hive.extend_from_slice(&hbin_size.to_le_bytes());
            hive.extend_from_slice(&[0u8; 20]);
            hive.extend_from_slice(&self.cells);
            hive.resize(4096 + hbin_size as usize, 0);
            hive
        }
    }

    fn encode_name(name: &str, ascii: bool) -> (Vec<u8>, u16) {
        if ascii {
            (name.as_bytes().to_vec(), 0x0020)
        } else {
            let units: Vec<u16> = name.encode_utf16().collect();
            let mut bytes = Vec::with_capacity(units.len() * 2);
            for unit in units {
                bytes.extend_from_slice(&unit.to_le_bytes());
            }
            (bytes, 0)
        }
    }

    fn nk_body(
        name: &str,
        ascii: bool,
        timestamp: u64,
        parent: u32,
        subkey_count: u32,
        subkey_list: u32,
        values: &[(u32, u32, u32, u16, Vec<u8>)],
    ) -> Vec<u8> {
        let (name_bytes, flags) = encode_name(name, ascii);
        let mut body = vec![0u8; 0x4C];
        body[0..2].copy_from_slice(b"nk");
        body[0x02..0x04].copy_from_slice(&flags.to_le_bytes());
        body[0x04..0x0C].copy_from_slice(&timestamp.to_le_bytes());
        body[0x10..0x14].copy_from_slice(&parent.to_le_bytes());
        body[0x14..0x18].copy_from_slice(&subkey_count.to_le_bytes());
        body[0x1C..0x20].copy_from_slice(&subkey_list.to_le_bytes());
        body[0x24..0x28].copy_from_slice(&(values.len() as u32).to_le_bytes());
        body[0x28..0x2C].copy_from_slice(&0u32.to_le_bytes());
        body[0x2C..0x30].copy_from_slice(&u32::MAX.to_le_bytes());
        body[0x30..0x34].copy_from_slice(&u32::MAX.to_le_bytes());
        body[0x48..0x4A].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        body[0x4A..0x4C].copy_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&name_bytes);
        body
    }

    fn vk_body(name: &str, ascii: bool, data_size: u32, data_offset: u32, value_type: u32) -> Vec<u8> {
        let (name_bytes, flags) = if ascii {
            (name.as_bytes().to_vec(), 0x0001u16)
        } else {
            let units: Vec<u16> = name.encode_utf16().collect();
            let mut bytes = Vec::new();
            for unit in units {
                bytes.extend_from_slice(&unit.to_le_bytes());
            }
            (bytes, 0u16)
        };
        let mut body = vec![0u8; 0x14];
        body[0..2].copy_from_slice(b"vk");
        body[0x02..0x04].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        body[0x04..0x08].copy_from_slice(&data_size.to_le_bytes());
        body[0x08..0x0C].copy_from_slice(&data_offset.to_le_bytes());
        body[0x0C..0x10].copy_from_slice(&value_type.to_le_bytes());
        body[0x10..0x12].copy_from_slice(&flags.to_le_bytes());
        body.extend_from_slice(&name_bytes);
        body
    }

    fn utf16_bytes(text: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes
    }

    /// Build a four-key hive exercising ASCII/UTF-16 names, lf/ri/li lists,
    /// regular/inline values, multi-string data, and all basic value types.
    fn fixture() -> Vec<u8> {
        let mut builder = HiveBuilder::new();

        // Leaf key with no children.
        let leaf_nk = builder.add_cell(&nk_body(
            "Leaf",
            false,
            133_485_408_300_000_000,
            0,
            0,
            0,
            &[],
        ));

        // Test key values.
        let greeting_data = builder.add_cell(&utf16_bytes("Hello\0"));
        let greeting_vk = builder.add_cell(&vk_body(
            "Greeting",
            true,
            "Hello\0".encode_utf16().count() as u32 * 2,
            greeting_data,
            0x0001,
        ));
        let count_vk = builder.add_cell(&vk_body("Count", true, 0x8000_0004, 42, 0x0004));
        // Inline bytes: data offset field stores little-endian inline bytes.
        let inline_field = u32::from_le_bytes([0xDE, 0xAD, 0, 0]);
        let inline_vk = builder.add_cell(&vk_body(
            "Inline",
            true,
            0x8000_0002,
            inline_field,
            0x0003,
        ));
        let multi_bytes = utf16_bytes("one\0two\0\0");
        let multi_data = builder.add_cell(&multi_bytes);
        let multi_vk = builder.add_cell(&vk_body(
            "Multi",
            false,
            multi_bytes.len() as u32,
            multi_data,
            0x0007,
        ));
        let test_values = builder.add_cell(
            &[
                greeting_vk, count_vk, inline_vk, multi_vk,
            ]
            .iter()
            .flat_map(|offset| offset.to_le_bytes())
            .collect::<Vec<_>>(),
        );
        let mut test_body = nk_body("Test", true, 133_485_408_200_000_000, 0, 1, 0, &[]);
        // Patch value count/list and subkey list after reserving the list cell.
        let li_leaf = [b'l', b'i', 1, 0]
            .into_iter()
            .chain(leaf_nk.to_le_bytes())
            .collect::<Vec<_>>();
        let test_list = builder.add_cell(&li_leaf);
        test_body[0x1C..0x20].copy_from_slice(&test_list.to_le_bytes());
        test_body[0x24..0x28].copy_from_slice(&4u32.to_le_bytes());
        test_body[0x28..0x2C].copy_from_slice(&test_values.to_le_bytes());
        let test_nk = builder.add_cell(&test_body);

        // Software key points to Test through an ri -> li indirection.
        let li_body = [b'l', b'i', 1, 0]
            .into_iter()
            .chain(test_nk.to_le_bytes())
            .collect::<Vec<_>>();
        let inner_li = builder.add_cell(&li_body);

        let ri_body = [b'r', b'i', 1, 0]
            .into_iter()
            .chain(inner_li.to_le_bytes())
            .collect::<Vec<_>>();
        let ri_list = builder.add_cell(&ri_body);

        let mut software_body = nk_body(
            "Software",
            false,
            133_485_408_100_000_000,
            0,
            1,
            ri_list,
            &[],
        );
        software_body[0x24..0x28].copy_from_slice(&0u32.to_le_bytes());
        let software_nk = builder.add_cell(&software_body);

        let lf_body = [b'l', b'f', 1, 0]
            .into_iter()
            .chain(software_nk.to_le_bytes())
            .chain(0x1234_5678u32.to_le_bytes())
            .collect::<Vec<_>>();
        let root_list = builder.add_cell(&lf_body);

        let root_body = nk_body(
            "ROOT",
            true,
            133_485_408_000_000_000,
            0xFFFF_FFFF,
            1,
            root_list,
            &[],
        );
        let root_nk = builder.add_cell(&root_body);
        builder.build(root_nk)
    }

    #[test]
    fn parses_keys_paths_lists_and_values() {
        let hive_bytes = fixture();
        let src = BufferSource::new(hive_bytes);
        let hive = parse(&src, 0, src.len(), RegistryOptions::default()).unwrap();
        assert_eq!(hive.hive_name, "SYSTEM");
        assert_eq!((hive.major_version, hive.minor_version), (1, 5));
        assert!(hive.checksum_valid);
        assert!(hive.sequences_match);
        assert_eq!(hive.checksum_stored, hive.checksum_calculated);
        assert_eq!(hive.last_written.as_deref(), Some("2024-01-01T00:00:00Z"));
        let paths: Vec<&str> = hive.keys.iter().map(|key| key.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "ROOT",
                "ROOT\\Software",
                "ROOT\\Software\\Test",
                "ROOT\\Software\\Test\\Leaf",
            ]
        );
        let test = &hive.keys[2];
        assert_eq!(test.value_count, 4);
        assert_eq!(test.values.len(), 4);
        let greeting = &test.values[0];
        assert_eq!(greeting.name, "Greeting");
        assert_eq!(greeting.type_name, "REG_SZ");
        assert_eq!(greeting.data, json!("Hello"));
        assert_eq!(greeting.data_size, 12);
        assert!(!greeting.truncated);
        let count = &test.values[1];
        assert_eq!(count.type_name, "REG_DWORD");
        assert_eq!(count.data, json!(42));
        let inline = &test.values[2];
        assert!(inline.inline);
        assert_eq!(inline.type_name, "REG_BINARY");
        assert_eq!(inline.data, json!("dead"));
        let multi = &test.values[3];
        assert_eq!(multi.type_name, "REG_MULTI_SZ");
        assert_eq!(multi.data, json!(["one", "two"]));
        assert_eq!(hive.value_count(), 4);
        assert!(hive.warnings.is_empty(), "{:?}", hive.warnings);
    }

    #[test]
    fn rejects_non_hive_and_truncated_header() {
        let mut non_hive = b"not a registry hive".to_vec();
        non_hive.resize(4096, 0);
        let src = BufferSource::new(non_hive);
        assert!(matches!(
            parse(&src, 0, src.len(), RegistryOptions::default()),
            Err(Error::InvalidSource(_))
        ));
        let src = BufferSource::new(vec![0u8; 128]);
        assert!(matches!(
            parse(&src, 0, src.len(), RegistryOptions::default()),
            Err(Error::Corrupt(_))
        ));
    }

    #[test]
    fn checksum_mismatch_is_reported_without_hiding_keys() {
        let mut bytes = fixture();
        bytes[0x1FC] ^= 0xFF;
        let src = BufferSource::new(bytes);
        let hive = parse(&src, 0, src.len(), RegistryOptions::default()).unwrap();
        assert!(!hive.checksum_valid);
        assert_eq!(hive.keys.len(), 4);
        assert!(hive.warnings.iter().any(|warning| warning.contains("checksum")));
    }

    #[test]
    fn limits_bound_keys_values_and_data() {
        let bytes = fixture();
        let src = BufferSource::new(bytes);
        let hive = parse(
            &src,
            0,
            src.len(),
            RegistryOptions {
                max_keys: 4,
                max_values: 2,
                max_value_bytes: 2,
            },
        )
        .unwrap();
        assert_eq!(hive.keys.len(), 4);
        assert!(hive
            .warnings
            .iter()
            .any(|warning| warning.contains("value list limited")));
        assert!(hive
            .warnings
            .iter()
            .any(|warning| warning.contains("data truncated")));
        let test = &hive.keys[2];
        assert_eq!(test.values.len(), 2);
        assert!(test.values[0].truncated);
        assert_eq!(test.values[0].data, json!("H"));

        let hive = parse(
            &src,
            0,
            src.len(),
            RegistryOptions {
                max_keys: 2,
                ..RegistryOptions::default()
            },
        )
        .unwrap();
        assert_eq!(hive.keys.len(), 2);
        assert!(hive.warnings.iter().any(|warning| warning.contains("key limit")));
    }

    #[test]
    fn key_cycle_terminates_with_warning() {
        let mut builder = HiveBuilder::new();
        let mut root_body = nk_body("ROOT", true, 0, 0xFFFF_FFFF, 1, 0, &[]);
        let root = builder.add_cell(&root_body);
        // Root points at itself through an li list.
        let list = builder.add_cell(
            &[b'l', b'i', 1, 0]
                .into_iter()
                .chain(root.to_le_bytes())
                .collect::<Vec<_>>(),
        );
        root_body[0x1C..0x20].copy_from_slice(&list.to_le_bytes());
        // Rebuild with the root cell's list pointer patched in place.
        let bytes = builder.build(root);
        let list_ptr = list.to_le_bytes();
        // Root's NK body lives immediately after its 4-byte cell size at
        // relative 0x20, and the list offset field is at body + 0x1C.
        let mut bytes = bytes;
        let root_body_at = 4096 + 0x20 + 4;
        bytes[root_body_at + 0x1C..root_body_at + 0x20].copy_from_slice(&list_ptr);
        let src = BufferSource::new(bytes);
        let hive = parse(&src, 0, src.len(), RegistryOptions::default()).unwrap();
        assert_eq!(hive.keys.len(), 1);
        assert!(hive.warnings.iter().any(|warning| warning.contains("cycle")));
    }

    #[test]
    fn parses_large_db_indirect_value() {
        // Build a hive with one value whose data size exceeds the direct
        // threshold and is split across two db segments.
        let mut builder = HiveBuilder::new();
        let declared = 0x3FD8u32 + 5;
        let part1 = vec![b'A'; 0x3FD8];
        let part2 = b"BBBBB".to_vec();
        let seg1 = builder.add_cell(&part1);
        let seg2 = builder.add_cell(&part2);
        let list = builder.add_cell(
            &[seg1, seg2]
                .iter()
                .flat_map(|offset| offset.to_le_bytes())
                .collect::<Vec<_>>(),
        );
        let db_body = [b'd', b'b', 0, 0]
            .into_iter()
            .chain(list.to_le_bytes())
            .collect::<Vec<_>>();
        let db = builder.add_cell(&db_body);
        let vk = builder.add_cell(&vk_body("Blob", true, declared, db, 0x0003));
        let values = builder.add_cell(&vk.to_le_bytes());
        let mut root_body = nk_body("ROOT", true, 0, 0xFFFF_FFFF, 0, 0, &[]);
        root_body[0x24..0x28].copy_from_slice(&1u32.to_le_bytes());
        root_body[0x28..0x2C].copy_from_slice(&values.to_le_bytes());
        let root = builder.add_cell(&root_body);
        let bytes = builder.build(root);
        let src = BufferSource::new(bytes);
        let hive = parse(
            &src,
            0,
            src.len(),
            RegistryOptions {
                max_value_bytes: 0x4000,
                ..RegistryOptions::default()
            },
        )
        .unwrap();
        let value = &hive.keys[0].values[0];
        assert_eq!(value.data_size, declared);
        assert!(!value.truncated, "{:?}", hive.warnings);
        let hex = value.data.as_str().unwrap();
        assert_eq!(hex.len(), declared as usize * 2);
        assert!(hex.starts_with("4141"));
        assert!(hex.ends_with("4242424242"));
    }
}
