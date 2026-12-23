use pcap::{Address, Device, DeviceFlags};

use crate::networking::capture_library;
use crate::networking::types::adapter_info::friendly_name;

use vensniffer_packet_parser::LinkType;

/// Represents the current inspected device.
/// Used to keep in sync the device addresses in case of changes
/// (e.g., device not connected to the internet acquires new IP address)
#[derive(Clone, Debug)]
pub struct MyDevice {
    name: String,
    /// Name the user knows it by, where that is another one
    label: Option<String>,
    desc: Option<String>,
    addresses: Vec<Address>,
    link_type: Option<LinkType>,
}

impl MyDevice {
    pub fn to_pcap_device(&self) -> Device {
        for device in capture_library::devices().unwrap_or_default() {
            if device.name.eq(&self.name) {
                return device;
            }
        }
        Device {
            name: String::new(),
            desc: None,
            addresses: vec![],
            flags: DeviceFlags::empty(),
        }
    }

    pub fn from_pcap_device(device: Device) -> Self {
        MyDevice {
            label: friendly_name(&device.name),
            name: device.name,
            desc: device.desc,
            addresses: device.addresses,
            link_type: None,
        }
    }

    pub fn get_name(&self) -> &String {
        &self.name
    }

    /// The name to show. Windows calls its devices `\Device\NPF_{...}` and adapters "Wi-Fi"
    pub fn label(&self) -> &str {
        self.label.as_deref().unwrap_or(&self.name)
    }

    pub fn get_desc(&self) -> Option<&String> {
        self.desc.as_ref()
    }

    pub fn get_addresses(&self) -> &Vec<Address> {
        &self.addresses
    }

    pub fn set_addresses(&mut self, addresses: Vec<Address>) {
        self.addresses = addresses;
    }

    pub fn get_link_type(&self) -> Option<LinkType> {
        self.link_type
    }

    pub fn set_link_type(&mut self, link_type: Option<LinkType>) {
        self.link_type = link_type;
    }
}
