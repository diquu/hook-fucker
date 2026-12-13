use anyhow::{anyhow, Result};
use std::{ffi::c_void, ptr::null_mut};

const FILTER_AGGREGATE_BASIC_INFORMATION: u32 = 1;
const FLTFL_AGGREGATE_INFO_IS_MINIFILTER: u32 = 1;
const FLTFL_AGGREGATE_INFO_IS_LEGACYFILTER: u32 = 2;
const HRESULT_S_OK: i32 = 0;
const HRESULT_NO_MORE_ITEMS: i32 = 0x8007_0103u32 as i32;
const MAX_FILTER_BUFFER: usize = 64 * 1024;
const MAX_FILTER_COUNT: usize = 2048;

#[link(name = "FltLib")]
unsafe extern "system" {
    fn FilterFindFirst(
        information_class: u32,
        buffer: *mut c_void,
        buffer_size: u32,
        bytes_returned: *mut u32,
        search_handle: *mut *mut c_void,
    ) -> i32;

    fn FilterFindNext(
        search_handle: *mut c_void,
        information_class: u32,
        buffer: *mut c_void,
        buffer_size: u32,
        bytes_returned: *mut u32,
    ) -> i32;

    fn FilterFindClose(search_handle: *mut c_void) -> i32;
}

#[derive(Clone, Debug)]
pub struct FilterInfo {
    pub name: String,
    pub kind: &'static str,
    pub altitude: Option<String>,
    pub instances: Option<u32>,
}

#[derive(Debug, Default)]
pub struct FilterInventory {
    pub filters: Vec<FilterInfo>,
    pub complete: bool,
    pub issue: Option<String>,
}

struct FilterSearch(*mut c_void);

impl Drop for FilterSearch {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = FilterFindClose(self.0);
            }
        }
    }
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    Some(u16::from_le_bytes(data.get(offset..end)?.try_into().ok()?))
}

fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    Some(u32::from_le_bytes(data.get(offset..end)?.try_into().ok()?))
}

fn read_utf16_at(data: &[u8], offset: usize, byte_length: usize) -> Option<String> {
    if byte_length == 0 || byte_length % 2 != 0 {
        return None;
    }

    let end = offset.checked_add(byte_length)?;
    let bytes = data.get(offset..end)?;
    let words: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect();
    Some(String::from_utf16_lossy(&words))
}

fn parse_filter_information(data: &[u8]) -> Option<FilterInfo> {
    let flags = read_u32(data, 4)?;

    match flags {
        FLTFL_AGGREGATE_INFO_IS_MINIFILTER => {
            let instances = read_u32(data, 12)?;
            let name_length = read_u16(data, 16)? as usize;
            let name_offset = read_u16(data, 18)? as usize;
            let altitude_length = read_u16(data, 20)? as usize;
            let altitude_offset = read_u16(data, 22)? as usize;

            Some(FilterInfo {
                name: read_utf16_at(data, name_offset, name_length)?,
                kind: "MINIFILTER",
                altitude: read_utf16_at(data, altitude_offset, altitude_length),
                instances: Some(instances),
            })
        }
        FLTFL_AGGREGATE_INFO_IS_LEGACYFILTER => {
            let name_length = read_u16(data, 8)? as usize;
            let name_offset = read_u16(data, 10)? as usize;

            Some(FilterInfo {
                name: read_utf16_at(data, name_offset, name_length)?,
                kind: "LEGACY FILTER",
                altitude: None,
                instances: None,
            })
        }
        _ => None,
    }
}

fn aligned_filter_buffer() -> Vec<u64> {
    vec![0u64; MAX_FILTER_BUFFER / std::mem::size_of::<u64>()]
}

pub fn enumerate_filters() -> FilterInventory {
    let mut inventory = FilterInventory::default();
    let mut storage = aligned_filter_buffer();
    let mut bytes_returned = 0u32;
    let mut raw_handle = null_mut();

    let first = unsafe {
        FilterFindFirst(
            FILTER_AGGREGATE_BASIC_INFORMATION,
            storage.as_mut_ptr().cast(),
            (storage.len() * std::mem::size_of::<u64>()) as u32,
            &mut bytes_returned,
            &mut raw_handle,
        )
    };

    if first == HRESULT_NO_MORE_ITEMS {
        inventory.complete = true;
        return inventory;
    }
    if first != HRESULT_S_OK {
        inventory.issue = Some(format!(
            "FilterFindFirst failed with HRESULT 0x{:08X} ({} bytes required/returned).",
            first as u32, bytes_returned
        ));
        return inventory;
    }

    let search = FilterSearch(raw_handle);
    let returned = (bytes_returned as usize).min(MAX_FILTER_BUFFER);
    if let Some(filter) = parse_filter_information(
        &unsafe {
            std::slice::from_raw_parts(storage.as_ptr().cast::<u8>(), returned)
        },
    ) {
        inventory.filters.push(filter);
    } else {
        inventory.issue = Some("FilterFindFirst returned an invalid filter-information record.".to_string());
        return inventory;
    }

    loop {
        if inventory.filters.len() >= MAX_FILTER_COUNT {
            inventory.issue = Some(format!(
                "Filter enumeration stopped at the safety limit of {MAX_FILTER_COUNT} entries."
            ));
            return inventory;
        }

        storage.fill(0);
        bytes_returned = 0;
        let next = unsafe {
            FilterFindNext(
                search.0,
                FILTER_AGGREGATE_BASIC_INFORMATION,
                storage.as_mut_ptr().cast(),
                (storage.len() * std::mem::size_of::<u64>()) as u32,
                &mut bytes_returned,
            )
        };

        if next == HRESULT_NO_MORE_ITEMS {
            inventory.complete = true;
            break;
        }
        if next != HRESULT_S_OK {
            inventory.issue = Some(format!(
                "FilterFindNext failed with HRESULT 0x{:08X}.",
                next as u32
            ));
            break;
        }

        let returned = (bytes_returned as usize).min(MAX_FILTER_BUFFER);
        let record = unsafe {
            std::slice::from_raw_parts(storage.as_ptr().cast::<u8>(), returned)
        };
        if let Some(filter) = parse_filter_information(record) {
            inventory.filters.push(filter);
        } else {
            inventory.issue = Some("FilterFindNext returned an invalid filter-information record.".to_string());
            break;
        }
    }

    inventory.filters.sort_by(|left, right| {
        left.name
            .to_ascii_lowercase()
            .cmp(&right.name.to_ascii_lowercase())
    });
    inventory
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u16(data: &mut [u8], offset: usize, value: u16) {
        data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(data: &mut [u8], offset: usize, value: u32) {
        data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_utf16(data: &mut [u8], offset: usize, value: &str) -> usize {
        let bytes: Vec<u8> = value.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let length = bytes.len();
        data[offset..offset + length].copy_from_slice(&bytes);
        length
    }

    #[test]
    fn parses_minifilter_name_altitude_and_instance_count() {
        let mut data = vec![0u8; 96];
        put_u32(&mut data, 4, FLTFL_AGGREGATE_INFO_IS_MINIFILTER);
        put_u32(&mut data, 12, 3);
        let name_length = put_utf16(&mut data, 32, "SampleFilter");
        put_u16(&mut data, 16, name_length as u16);
        put_u16(&mut data, 18, 32);
        let altitude_length = put_utf16(&mut data, 64, "385201");
        put_u16(&mut data, 20, altitude_length as u16);
        put_u16(&mut data, 22, 64);

        let filter = parse_filter_information(&data).unwrap();
        assert_eq!(filter.name, "SampleFilter");
        assert_eq!(filter.altitude.as_deref(), Some("385201"));
        assert_eq!(filter.instances, Some(3));
        assert_eq!(filter.kind, "MINIFILTER");
    }

    #[test]
    fn parses_legacy_filter_name() {
        let mut data = vec![0u8; 48];
        put_u32(&mut data, 4, FLTFL_AGGREGATE_INFO_IS_LEGACYFILTER);
        let name_length = put_utf16(&mut data, 16, "LegacyFsFilter");
        put_u16(&mut data, 8, name_length as u16);
        put_u16(&mut data, 10, 16);

        let filter = parse_filter_information(&data).unwrap();
        assert_eq!(filter.name, "LegacyFsFilter");
        assert_eq!(filter.kind, "LEGACY FILTER");
        assert_eq!(filter.altitude, None);
        assert_eq!(filter.instances, None);
    }

    #[test]
    fn rejects_unknown_or_truncated_filter_records() {
        assert!(parse_filter_information(&[0, 0, 0, 0, 9, 0, 0, 0]).is_none());
        let mut truncated = vec![0u8; 20];
        put_u32(&mut truncated, 4, FLTFL_AGGREGATE_INFO_IS_MINIFILTER);
        assert!(parse_filter_information(&truncated).is_none());
    }
}
