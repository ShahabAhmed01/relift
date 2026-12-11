//! Read-only FUSE mount for browsing recovered candidates without extraction.
//!
//! `relift mount <session> <mountpoint>` presents a session's recovered
//! candidates as a read-only filesystem. Each candidate appears at its
//! original path (or a generated name for carved files), and file data is
//! read on-demand from the source image at the candidate's byte extents.
//! Nothing is extracted to disk and the source is never written.
//!
//! Currently supported on Linux and macOS (via osxfuse/macFUSE). Windows is
//! not supported (WinFsp would be needed).
//!
//! Fail-closed: if the source identity no longer matches the session, the
//! mount is refused. All file content is read through the read-only
//! [`ReadOnlySource`], so the mount cannot modify evidence.

use crate::candidate::{Candidate, DataLocation, Segment};
use crate::error::{Error, Result};
use crate::session::{load_candidates, load_header};
use crate::source::{open_source, ReadOnlySource};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// A read-only FUSE filesystem presenting recovered candidates from a session.
#[allow(missing_debug_implementations)]
pub struct FuseFilesystem {
    /// The opened source (read-only).
    pub source: Box<dyn ReadOnlySource>,
    /// Nodes indexed by inode.
    pub nodes: BTreeMap<u64, Node>,
    /// Path -> inode lookup.
    pub path_to_inode: BTreeMap<String, u64>,
    /// Next inode to assign.
    pub next_inode: u64,
}

/// A node in the FUSE filesystem tree.
#[derive(Debug, Clone)]
pub enum Node {
    /// A directory.
    Dir {
        name: String,
        children: Vec<u64>, // child inodes
    },
    /// A file backed by a candidate.
    File {
        name: String,
        size: u64,
        /// Contiguous data extents (offset, length) into the source.
        extents: Vec<(u64, u64)>,
    },
}

/// Open a session and build the in-memory filesystem tree.
pub fn open_session(session_dir: &Path, source_path: Option<&Path>) -> Result<Arc<FuseFilesystem>> {
    let header = load_header(session_dir).map_err(|e| {
        Error::Session(format!(
            "could not read session {}: {e}",
            session_dir.display()
        ))
    })?;
    let candidates = load_candidates(session_dir)?;

    // Resolve the source path: explicit override, otherwise the session's
    // recorded path.
    let src_path = match source_path {
        Some(p) => p.to_path_buf(),
        None => PathBuf::from(&header.source.path),
    };

    let source = open_source(&src_path).map_err(|e| {
        Error::corrupt(format!("could not open source {}: {e}", src_path.display()))
    })?;

    // Verify the opened source still matches the session.
    crate::source::ensure_same_source(&header.source, &source.identity())
        .map_err(|e| Error::Session(format!("session source mismatch: {e}")))?;

    let mut fs = FuseFilesystem {
        source,
        nodes: BTreeMap::new(),
        path_to_inode: BTreeMap::new(),
        next_inode: 1,
    };

    // Create root directory.
    let root_inode = fs.next_inode;
    fs.next_inode += 1;
    fs.nodes.insert(
        root_inode,
        Node::Dir {
            name: String::new(),
            children: Vec::new(),
        },
    );
    fs.path_to_inode.insert(String::new(), root_inode);

    // Insert each candidate into the tree.
    for cand in &candidates {
        let extents = match candidate_extents(cand) {
            Some(e) if !e.is_empty() => e,
            _ => continue,
        };

        let display = cand.display_path();
        fs.insert_path(&display, cand.id, cand.size, extents)?;
    }

    Ok(Arc::new(fs))
}

/// Extract contiguous data extents from a candidate, if any.
fn candidate_extents(cand: &Candidate) -> Option<Vec<(u64, u64)>> {
    match &cand.data {
        DataLocation::Extents { extents } => {
            let mut out = Vec::new();
            for e in extents {
                out.push((e.offset, e.length));
            }
            Some(out)
        }
        DataLocation::Raw { offset, length } => Some(vec![(*offset, *length)]),
        DataLocation::Resident { bytes } if !bytes.is_empty() => {
            // Resident data isn't in the source; mount can't serve it.
            None
        }
        DataLocation::Segments { segments } => {
            let mut out = Vec::new();
            for seg in segments {
                if let Segment::Data { offset, length } = seg {
                    out.push((*offset, *length));
                }
            }
            if out.is_empty() {
                None
            } else {
                Some(out)
            }
        }
        _ => None,
    }
}

impl FuseFilesystem {
    /// Insert a file path into the tree, creating intermediate directories.
    fn insert_path(
        &mut self,
        display: &str,
        _id: u64,
        size: u64,
        extents: Vec<(u64, u64)>,
    ) -> Result<()> {
        let parts: Vec<&str> = display.split('/').filter(|p| !p.is_empty()).collect();
        if parts.is_empty() {
            return Ok(());
        }

        let mut cur_path = String::new();
        let mut cur_inode = self
            .path_to_inode
            .get("")
            .copied()
            .ok_or_else(|| Error::Session("missing root inode".into()))?;

        // Create intermediate directories (all parts except the last).
        for (i, part) in parts.iter().enumerate() {
            let is_last = i == parts.len() - 1;
            let next_path = if cur_path.is_empty() {
                part.to_string()
            } else {
                format!("{cur_path}/{part}")
            };

            if is_last {
                // Create the file node.
                let inode = self.next_inode;
                self.next_inode += 1;
                self.nodes.insert(
                    inode,
                    Node::File {
                        name: part.to_string(),
                        size,
                        extents: extents.clone(),
                    },
                );
                self.path_to_inode.insert(next_path.clone(), inode);

                // Add as child of parent directory.
                if let Some(Node::Dir { children, .. }) = self.nodes.get_mut(&cur_inode) {
                    children.push(inode);
                }
            } else {
                // Create or find the directory node.
                let dir_inode = self
                    .path_to_inode
                    .get(&next_path)
                    .copied()
                    .unwrap_or_else(|| {
                        let inode = self.next_inode;
                        self.next_inode += 1;
                        self.nodes.insert(
                            inode,
                            Node::Dir {
                                name: part.to_string(),
                                children: Vec::new(),
                            },
                        );
                        self.path_to_inode.insert(next_path.clone(), inode);
                        // Add as child of parent directory.
                        if let Some(Node::Dir { children, .. }) = self.nodes.get_mut(&cur_inode) {
                            children.push(inode);
                        }
                        inode
                    });

                cur_path = next_path;
                cur_inode = dir_inode;
            }
        }

        Ok(())
    }

    /// Look up an entry by path. Returns (inode, node).
    #[allow(dead_code)]
    fn lookup_path(&self, path: &str) -> Option<(u64, &Node)> {
        let norm = path.trim_start_matches('/');
        if norm.is_empty() || norm == "." {
            let root_inode = *self.path_to_inode.get("")?;
            return self.nodes.get(&root_inode).map(|n| (root_inode, n));
        }
        let inode = self.path_to_inode.get(norm)?;
        self.nodes.get(inode).map(|n| (*inode, n))
    }

    /// List children names of a directory inode.
    pub fn read_dir(&self, inode: u64) -> Vec<(String, u64)> {
        let mut out = Vec::new();
        if let Some(Node::Dir { children, .. }) = self.nodes.get(&inode) {
            for &child_inode in children {
                if let Some(node) = self.nodes.get(&child_inode) {
                    let name = match node {
                        Node::Dir { name, .. } => name.clone(),
                        Node::File { name, .. } => name.clone(),
                    };
                    out.push((name, child_inode));
                }
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Read bytes from a file node at `offset` into `buf`.
    ///
    /// `offset` is the logical file offset. Each extent is a consecutive run of
    /// file content stored at its own source offset, so file offsets must be
    /// mapped through the extent list rather than used as source offsets
    /// directly.
    pub fn read_file(&self, node: &Node, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let extents = match node {
            Node::File { extents, .. } => extents,
            Node::Dir { .. } => return Ok(0),
        };

        let request_end = offset.saturating_add(buf.len() as u64);
        let mut written_end = 0usize;
        let mut file_pos = 0u64;

        for (ext_offset, ext_length) in extents {
            let ext_end = file_pos.saturating_add(*ext_length);
            if ext_end > offset {
                let overlap_start = offset.max(file_pos);
                let overlap_end = request_end.min(ext_end);
                if overlap_end > overlap_start {
                    let read_len = (overlap_end - overlap_start) as usize;
                    let source_start = ext_offset.saturating_add(overlap_start - file_pos);
                    let mut tmp = vec![0u8; read_len];
                    let n = self.source.read_at(source_start, &mut tmp)?;
                    let buf_start = (overlap_start - offset) as usize;
                    let to_copy = n.min(read_len);
                    buf[buf_start..buf_start + to_copy].copy_from_slice(&tmp[..to_copy]);
                    written_end = written_end.max(buf_start + to_copy);
                    if written_end >= buf.len() {
                        break;
                    }
                }
            }
            file_pos = ext_end;
            if file_pos >= request_end {
                break;
            }
        }
        Ok(written_end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_path_and_lookup() {
        let mut fs = FuseFilesystem {
            source: Box::new(crate::source::BufferSource::new(vec![])),
            nodes: BTreeMap::new(),
            path_to_inode: BTreeMap::new(),
            next_inode: 1,
        };
        let root = fs.next_inode;
        fs.next_inode += 1;
        fs.nodes.insert(
            root,
            Node::Dir {
                name: String::new(),
                children: Vec::new(),
            },
        );
        fs.path_to_inode.insert(String::new(), root);

        fs.insert_path("a/b/c.txt", 1, 100, vec![(0, 100)]).unwrap();
        fs.insert_path("a/b/d.txt", 2, 200, vec![(200, 200)])
            .unwrap();
        fs.insert_path("top.txt", 3, 50, vec![(0, 50)]).unwrap();

        // Root should have children: a, top.txt
        let root_children = fs.read_dir(root);
        let names: Vec<_> = root_children.iter().map(|(n, _)| n.clone()).collect();
        assert!(names.contains(&"a".to_string()));
        assert!(names.contains(&"top.txt".to_string()));

        // Lookup a/b/c.txt
        let (ino, node) = fs.lookup_path("a/b/c.txt").unwrap();
        match node {
            Node::File { size, .. } => assert_eq!(*size, 100),
            _ => panic!("expected file"),
        }
        // Inode assignment: root=1, then a=2, b=3, c.txt=4, d.txt=5, top.txt=6.
        assert_eq!(ino, 4);

        // Read dir "a"
        let (_, dir_node) = fs.lookup_path("a").unwrap();
        match dir_node {
            Node::Dir { children, .. } => {
                assert_eq!(children.len(), 1); // only b
            }
            _ => panic!("expected dir"),
        }
    }

    #[test]
    fn read_file_returns_extent_data() {
        let source_data = vec![0x42u8; 1000];
        let mut fs = FuseFilesystem {
            source: Box::new(crate::source::BufferSource::new(source_data.clone())),
            nodes: BTreeMap::new(),
            path_to_inode: BTreeMap::new(),
            next_inode: 1,
        };
        let root = fs.next_inode;
        fs.next_inode += 1;
        fs.nodes.insert(
            root,
            Node::Dir {
                name: String::new(),
                children: Vec::new(),
            },
        );
        fs.path_to_inode.insert(String::new(), root);

        fs.insert_path("file.bin", 1, 100, vec![(100, 100)])
            .unwrap();
        let (_, node) = fs.lookup_path("file.bin").unwrap();

        let mut buf = [0u8; 50];
        let n = fs.read_file(node, 0, &mut buf).unwrap();
        assert_eq!(n, 50);
        // Data at source offset 100 should be 0x42
        assert!(buf.iter().all(|&b| b == 0x42));
    }

    #[test]
    fn read_file_maps_logical_offsets_across_extents() {
        let source_data: Vec<u8> = (0..400).map(|i| i as u8).collect();
        let mut fs = FuseFilesystem {
            source: Box::new(crate::source::BufferSource::new(source_data)),
            nodes: BTreeMap::new(),
            path_to_inode: BTreeMap::new(),
            next_inode: 1,
        };
        let root = fs.next_inode;
        fs.next_inode += 1;
        fs.nodes.insert(
            root,
            Node::Dir {
                name: String::new(),
                children: Vec::new(),
            },
        );
        fs.path_to_inode.insert(String::new(), root);

        // Logical bytes 0..100 live at source 100..200; logical 100..200 live
        // at source 300..400.
        fs.insert_path("split.bin", 1, 200, vec![(100, 100), (300, 100)])
            .unwrap();
        let (_, node) = fs.lookup_path("split.bin").unwrap();

        let mut buf = [0u8; 10];
        let n = fs.read_file(node, 10, &mut buf).unwrap();
        assert_eq!(n, 10);
        assert_eq!(buf, [110, 111, 112, 113, 114, 115, 116, 117, 118, 119]);

        // Crossing the extent boundary must read both runs in file order.
        let mut buf = [0u8; 20];
        let n = fs.read_file(node, 90, &mut buf).unwrap();
        assert_eq!(n, 20);
        let expected: Vec<u8> = (190..200).chain(300..310).map(|i| i as u8).collect();
        assert_eq!(buf.as_slice(), expected.as_slice());

        // Reads past the end of the file return no data.
        let mut buf = [0u8; 10];
        assert_eq!(fs.read_file(node, 250, &mut buf).unwrap(), 0);
    }
}
