use crate::process::{BorrowedProcess, Process, memory::ProcessMemoryBuffer};
use std::{io, mem, ptr::NonNull};

pub trait RawAllocator {
    type Error;
    type Alloc;

    fn alloc(&mut self, size: usize) -> Result<Self::Alloc, Self::Error>;
    fn free(&mut self, allocation: &Self::Alloc);
}

#[derive(Debug)]
pub struct DynamicMultiBufferAllocator<'a> {
    process: BorrowedProcess<'a>,
    pages: Vec<FixedBufferAllocator<'a>>,
}

impl<'a> DynamicMultiBufferAllocator<'a> {
    pub const fn new(process: BorrowedProcess<'a>) -> Self {
        Self {
            process,
            pages: Vec::new(),
        }
    }

    pub fn process(&self) -> BorrowedProcess<'_> {
        self.process.borrowed()
    }

    fn alloc_page(&mut self, min_size: usize) -> Result<&mut FixedBufferAllocator<'a>, io::Error> {
        let os_page_size = ProcessMemoryBuffer::os_page_size();
        let page_size = (min_size / os_page_size + 1) * os_page_size;
        let mem = ProcessMemoryBuffer::allocate(self.process, page_size)?;
        let page = FixedBufferAllocator::new(mem);
        self.pages.push(page);
        Ok(self.pages.last_mut().unwrap())
    }

    pub fn count_allocated_bytes(&self) -> usize {
        self.pages
            .iter()
            .map(|page| page.count_allocated_bytes())
            .sum()
    }
}

impl RawAllocator for DynamicMultiBufferAllocator<'_> {
    type Error = io::Error;
    type Alloc = Allocation;

    #[allow(clippy::needless_continue)]
    fn alloc(&mut self, size: usize) -> Result<Self::Alloc, Self::Error> {
        for page in &mut self.pages {
            match page.alloc(size) {
                Ok(allocation) => return Ok(allocation),
                Err(AllocError::Io(e)) => return Err(e),
                Err(AllocError::OutOfMemory) => continue,
            }
        }

        let page = self.alloc_page(size)?;
        match page.alloc(size) {
            Ok(allocation) => Ok(allocation),
            Err(AllocError::Io(e)) => Err(e),
            Err(AllocError::OutOfMemory) => unreachable!(),
        }
    }

    fn free(&mut self, allocation: &Self::Alloc) {
        for page in &mut self.pages {
            let page_start = page.mem.as_ptr() as usize;
            let page_end = page_start + page.mem.len();
            if allocation.base >= page_start && allocation.base < page_end {
                page.free(allocation);
                return;
            }
        }
        panic!("allocation not found");
    }
}

#[derive(Debug)]
pub struct FixedBufferAllocator<'a> {
    mem: ProcessMemoryBuffer<'a>,
    free_list: Vec<MemoryBlock>,
}

impl<'a> FixedBufferAllocator<'a> {
    pub fn new(mem: ProcessMemoryBuffer<'a>) -> Self {
        let free_list = vec![MemoryBlock {
            base: mem.as_ptr() as usize,
            len: mem.len(),
        }];
        Self { mem, free_list }
    }

    pub const fn memory(&self) -> &ProcessMemoryBuffer<'a> {
        &self.mem
    }

    pub fn process(&self) -> BorrowedProcess<'a> {
        self.memory().process()
    }

    pub fn count_allocated_bytes(&self) -> usize {
        self.mem.len() - self.count_free_bytes()
    }

    pub fn count_free_bytes(&self) -> usize {
        self.free_list.iter().map(|b| b.len).sum()
    }
}

impl RawAllocator for FixedBufferAllocator<'_> {
    type Error = AllocError;
    type Alloc = Allocation;

    fn alloc(&mut self, mut size: usize) -> Result<Allocation, AllocError> {
        // TODO: smarter alignment calculation
        size = (size + mem::size_of::<u64>() - 1) & !(mem::size_of::<u64>() - 1);

        for index in 0..self.free_list.len() {
            let block = &mut self.free_list[index];
            if block.len >= size {
                let alloc = Allocation {
                    base: block.base,
                    len: size,
                };
                block.base += size;
                block.len -= size;

                if block.len == 0 {
                    self.free_list.remove(index);
                }

                return Ok(alloc);
            }
        }
        Err(AllocError::OutOfMemory)
    }

    fn free(&mut self, alloc: &Allocation) {
        // Keep free blocks sorted by base address, merging adjacent neighbors.
        let index = self
            .free_list
            .iter()
            .position(|block| alloc.base < block.base)
            .unwrap_or(self.free_list.len());
        let merges_prev = index > 0
            && self.free_list[index - 1].base + self.free_list[index - 1].len == alloc.base;
        let merges_next =
            index < self.free_list.len() && alloc.base + alloc.len == self.free_list[index].base;

        match (merges_prev, merges_next) {
            (true, true) => {
                let next_len = self.free_list[index].len;
                let prev = &mut self.free_list[index - 1];
                prev.len += alloc.len + next_len;
                self.free_list.remove(index);
            }
            (true, false) => {
                self.free_list[index - 1].len += alloc.len;
            }
            (false, true) => {
                let next = &mut self.free_list[index];
                next.base = alloc.base;
                next.len += alloc.len;
            }
            (false, false) => {
                self.free_list.insert(
                    index,
                    MemoryBlock {
                        base: alloc.base,
                        len: alloc.len,
                    },
                );
            }
        }
    }
}

#[derive(Debug)]
pub struct MemoryBlock {
    base: usize,
    len: usize,
}

#[derive(Debug)]
pub struct Allocation {
    pub base: usize,
    pub len: usize,
}

impl Allocation {
    pub const fn as_ptr(&self) -> NonNull<u8> {
        unsafe { NonNull::new_unchecked(self.as_raw_ptr()) }
    }
    pub const fn as_raw_ptr(&self) -> *mut u8 {
        self.base as *mut u8
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AllocError {
    #[error("out of memory")]
    OutOfMemory,
    #[error("io error: {}", _0)]
    Io(#[from] io::Error),
}

#[cfg(test)]
struct AlignTestStruct {
    _a: u8,
    _b: u16,
    _c: u32,
    _d: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::memory::ProcessMemorySlice;

    #[test]
    fn single_alloc() {
        let process = BorrowedProcess::current();
        let mut allocator = DynamicMultiBufferAllocator::new(process);

        let data = [42u8; 100];
        let alloc = allocator.alloc(data.len()).unwrap();
        assert!(alloc.len >= data.len());
        let alloc_mem =
            unsafe { ProcessMemorySlice::from_raw_parts(alloc.as_raw_ptr(), alloc.len, process) };
        alloc_mem.write(0, &data).unwrap();

        assert_eq!(allocator.count_allocated_bytes(), alloc.len);
        assert!(allocator.count_allocated_bytes() >= data.len());
    }

    #[test]
    fn multi_alloc() {
        let process = BorrowedProcess::current();
        let mut allocator = DynamicMultiBufferAllocator::new(process);

        let data = &[42u8; 100];
        let mut allocated_bytes = 0;
        let mut actual_allocated_bytes = 0;
        for i in 1..data.len() {
            let alloc = allocator.alloc(i).unwrap();
            assert!(alloc.len >= i);
            let alloc_mem = unsafe {
                ProcessMemorySlice::from_raw_parts(alloc.as_raw_ptr(), alloc.len, process)
            };
            alloc_mem.write(0, &data[0..i]).unwrap();

            allocated_bytes += i;
            actual_allocated_bytes += alloc.len;
            assert!(allocator.count_allocated_bytes() >= allocated_bytes);
            assert_eq!(allocator.count_allocated_bytes(), actual_allocated_bytes);
        }
    }

    #[test]
    fn free() {
        let process = BorrowedProcess::current();
        let memory = ProcessMemoryBuffer::allocate(process, 512).unwrap();
        let mut allocator = FixedBufferAllocator::new(memory);

        assert_eq!(allocator.count_allocated_bytes(), 0);

        let a1 = checked_alloc(&mut allocator, 32);
        let a2 = checked_alloc(&mut allocator, 128);
        let a3 = checked_alloc(&mut allocator, 256);
        checked_free(&mut allocator, a2);
        let a4 = checked_alloc(&mut allocator, 64);
        let a5 = checked_alloc(&mut allocator, 32);
        checked_free(&mut allocator, a3);
        checked_free(&mut allocator, a1);
        checked_free(&mut allocator, a5);
        checked_free(&mut allocator, a4);

        assert_eq!(allocator.count_allocated_bytes(), 0);
    }

    fn checked_alloc(
        allocator: &mut FixedBufferAllocator<'_>,
        allocation_size: usize,
    ) -> Allocation {
        let free_bytes = allocator.count_free_bytes();
        let allocated_bytes = allocator.count_allocated_bytes();

        let alloc = allocator.alloc(allocation_size).unwrap();
        assert!(alloc.len >= allocation_size);

        assert_eq!(
            allocator.count_allocated_bytes(),
            allocated_bytes + alloc.len
        );
        assert_eq!(allocator.count_free_bytes(), free_bytes - alloc.len);

        alloc
    }

    fn checked_free(allocator: &mut FixedBufferAllocator<'_>, allocation: Allocation) {
        let free_bytes = allocator.count_free_bytes();
        let allocated_bytes = allocator.count_allocated_bytes();

        allocator.free(&allocation);

        assert_eq!(
            allocator.count_allocated_bytes(),
            allocated_bytes - allocation.len
        );
        assert_eq!(allocator.count_free_bytes(), free_bytes + allocation.len);
    }

    #[test]
    fn multi_page_alloc() {
        let process = BorrowedProcess::current();
        let mut allocator = DynamicMultiBufferAllocator::new(process);

        let page_size = ProcessMemoryBuffer::os_page_size();
        let alloc = allocator.alloc(page_size - 1).unwrap();
        assert!(alloc.len >= page_size - 1);
        let alloc = allocator.alloc(page_size - 1).unwrap();
        assert!(alloc.len >= page_size - 1);
    }

    #[test]
    #[allow(clippy::cast_ptr_alignment)]
    fn correct_align() {
        let process = BorrowedProcess::current();
        let memory = ProcessMemoryBuffer::allocate_page(process).unwrap();
        let mut allocator = FixedBufferAllocator::new(memory);

        let a1 = allocator.alloc(mem::size_of::<u8>()).unwrap();
        assert!(is_aligned(a1.as_raw_ptr().cast::<u8>()));
        let a2 = allocator.alloc(mem::size_of::<u16>()).unwrap();
        assert!(is_aligned(a2.as_raw_ptr().cast::<u16>()));
        let a3 = allocator.alloc(mem::size_of::<u32>()).unwrap();
        assert!(is_aligned(a3.as_raw_ptr().cast::<u32>()));
        let a4 = allocator.alloc(mem::size_of::<u64>()).unwrap();
        assert!(is_aligned(a4.as_raw_ptr().cast::<u64>()));
        let a5 = allocator.alloc(mem::size_of::<AlignTestStruct>()).unwrap();
        assert!(is_aligned(a5.as_raw_ptr().cast::<AlignTestStruct>()));
    }
    fn is_aligned<T>(ptr: *const T) -> bool {
        ptr.addr().is_multiple_of(mem::align_of::<T>())
    }

    #[test]
    fn large_alloc() {
        let process = BorrowedProcess::current();
        let mut allocator = DynamicMultiBufferAllocator::new(process);

        let page_size = ProcessMemoryBuffer::os_page_size();
        let alloc = allocator.alloc(page_size + 1).unwrap();
        assert!(alloc.len > page_size);
    }

    struct AlignTestStruct {
        _a: u8,
        _b: u16,
        _c: u32,
        _d: u64,
    }
}
