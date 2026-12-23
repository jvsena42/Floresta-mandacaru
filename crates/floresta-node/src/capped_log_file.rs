// SPDX-License-Identifier: MIT OR Apache-2.0

//! A log file that can't grow without limit.

use std::fs::File;
use std::fs::OpenOptions;
use std::fs::remove_file;
use std::fs::rename;
use std::io;
use std::io::BufRead;
use std::io::BufReader;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;

/// Appends to a log file. Once it is full, it is renamed with a `.1` suffix, replacing the
/// previous one, and a new file is started.
///
/// This keeps at least the last `max_len` bytes of the log once it has grown past that, in at
/// most twice the space.
pub(crate) struct CappedLogFile {
    path: PathBuf,
    old_path: PathBuf,
    file: File,
    len: u64,
    max_len: u64,
    at_line_start: bool,
}

impl CappedLogFile {
    /// Opens the log at `path`, creating it if needed.
    ///
    /// A log already over `max_len`, written before there was a limit, is cut down to the whole
    /// lines in its last `max_len` bytes, or to nothing if those can't be copied.
    pub(crate) fn open(path: impl Into<PathBuf>, max_len: u64) -> io::Result<Self> {
        let path = path.into();
        let mut old_path = path.clone().into_os_string();
        old_path.push(".1");
        let old_path = PathBuf::from(old_path);

        let file = Self::open_append(&path)?;
        let mut log = Self {
            len: file.metadata()?.len(),
            path,
            old_path,
            file,
            max_len,
            at_line_start: true,
        };
        if log.len > max_len {
            if log.copy_tail_to_old().is_err() {
                // Most likely the disk is full, which is when the space matters the most. Don't
                // leave part of a copy behind either.
                let _ = remove_file(&log.old_path);
            }
            log.clear()?;
        }

        Ok(log)
    }

    fn open_append(path: &Path) -> io::Result<File> {
        OpenOptions::new().create(true).append(true).open(path)
    }

    /// Copies the whole lines in the last `max_len` bytes to the old file.
    ///
    /// The line that is cut is left out: whoever hides private data in a line may not recognize
    /// what is left of it.
    fn copy_tail_to_old(&self) -> io::Result<()> {
        let mut current = File::open(&self.path)?;
        // One byte earlier, so a line that starts right at the limit is kept
        current.seek(SeekFrom::Start(self.len - self.max_len - 1))?;
        let mut current = BufReader::new(current);
        current.skip_until(b'\n')?;

        io::copy(&mut current, &mut File::create(&self.old_path)?)?;
        Ok(())
    }

    fn clear(&mut self) -> io::Result<()> {
        // On Windows, a file opened to append can't be truncated
        OpenOptions::new()
            .write(true)
            .open(&self.path)?
            .set_len(0)?;
        self.len = 0;
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        match rename(&self.path, &self.old_path) {
            Ok(()) => {}
            // It was already moved, but a new one couldn't be opened, or someone removed it.
            // Either way, there is nothing to move: start a new one.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            // Losing the log is better than filling the disk
            Err(_) => return self.clear(),
        }

        self.file = Self::open_append(&self.path)?;
        self.len = 0;
        Ok(())
    }
}

impl Write for CappedLogFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // A call carries whole lines, unless it is the rest of a short write. That one stays with
        // the start of its line, so that no line is split between the two files.
        let is_full = self.len + buf.len() as u64 > self.max_len;
        if self.len > 0 && self.at_line_start && is_full {
            self.rotate()?;
        }

        let written = self.file.write(buf)?;
        self.len += written as u64;
        if written > 0 {
            self.at_line_start = buf[written - 1] == b'\n';
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn read(dir: &Path, name: &str) -> String {
        fs::read_to_string(dir.join(name)).unwrap()
    }

    #[test]
    fn a_full_log_replaces_the_old_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = CappedLogFile::open(dir.path().join("debug.log"), 10).unwrap();

        for line in ["one..\n", "two\n", "three\n", "four\n", "five\n"] {
            log.write_all(line.as_bytes()).unwrap();
        }

        assert_eq!(read(dir.path(), "debug.log.1"), "three\n");
        assert_eq!(read(dir.path(), "debug.log"), "four\nfive\n");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn reopening_a_log_appends_and_counts_what_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("debug.log");
        fs::write(&path, "one..\n").unwrap();

        let mut log = CappedLogFile::open(&path, 10).unwrap();
        log.write_all(b"two\n").unwrap();
        assert_eq!(read(dir.path(), "debug.log"), "one..\ntwo\n");

        log.write_all(b"three\n").unwrap();
        assert_eq!(read(dir.path(), "debug.log.1"), "one..\ntwo\n");
        assert_eq!(read(dir.path(), "debug.log"), "three\n");
    }

    #[test]
    fn an_oversized_log_is_cut_to_the_whole_lines_of_its_tail() {
        // The limit falls inside "long line", then right at the start of "last line"
        for max_len in [15, 10] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("debug.log");
            fs::write(&path, "a very long line\nlast line\n").unwrap();

            let mut log = CappedLogFile::open(&path, max_len).unwrap();
            log.write_all(b"new\n").unwrap();

            assert_eq!(read(dir.path(), "debug.log.1"), "last line\n");
            assert_eq!(read(dir.path(), "debug.log"), "new\n");
        }
    }

    #[test]
    fn an_oversized_log_is_emptied_even_if_its_tail_cannot_be_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("debug.log");
        fs::write(&path, "a very long line\nlast line\n").unwrap();
        // Makes creating the old file fail
        fs::create_dir(dir.path().join("debug.log.1")).unwrap();

        let mut log = CappedLogFile::open(&path, 10).unwrap();
        log.write_all(b"new\n").unwrap();

        assert_eq!(read(dir.path(), "debug.log"), "new\n");
    }

    #[test]
    fn a_missing_log_does_not_cost_the_old_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = CappedLogFile::open(dir.path().join("debug.log"), 6).unwrap();

        // As if opening the new file had failed after the last one was moved
        log.write_all(b"one..\n").unwrap();
        fs::rename(dir.path().join("debug.log"), dir.path().join("debug.log.1")).unwrap();
        log.write_all(b"two..\n").unwrap();

        assert_eq!(read(dir.path(), "debug.log.1"), "one..\n");
        assert_eq!(read(dir.path(), "debug.log"), "two..\n");
    }

    #[test]
    fn the_rest_of_a_line_stays_with_its_start() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = CappedLogFile::open(dir.path().join("debug.log"), 6).unwrap();

        for part in ["one", " more\n", "two\n"] {
            log.write_all(part.as_bytes()).unwrap();
        }

        assert_eq!(read(dir.path(), "debug.log.1"), "one more\n");
        assert_eq!(read(dir.path(), "debug.log"), "two\n");
    }

    #[test]
    fn a_line_longer_than_the_limit_is_still_written() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = CappedLogFile::open(dir.path().join("debug.log"), 4).unwrap();

        log.write_all(b"too long\n").unwrap();
        log.write_all(b"b\n").unwrap();

        assert_eq!(read(dir.path(), "debug.log.1"), "too long\n");
        assert_eq!(read(dir.path(), "debug.log"), "b\n");
    }
}
