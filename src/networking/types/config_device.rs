use crate::gui::types::conf::deserialize_or_default;
use crate::networking::capture_library;
use crate::networking::types::my_device::MyDevice;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(default)]
pub struct ConfigDevice {
    #[serde(deserialize_with = "deserialize_or_default")]
    pub device_name: String,
}

impl Default for ConfigDevice {
    fn default() -> Self {
        Self {
            device_name: capture_library::default_device().name,
        }
    }
}

impl ConfigDevice {
    pub fn to_my_device(&self) -> MyDevice {
        for device in capture_library::devices().unwrap_or_default() {
            if device.name.eq(&self.device_name) {
                return MyDevice::from_pcap_device(device);
            }
        }
        MyDevice::from_pcap_device(capture_library::default_device())
    }
}
