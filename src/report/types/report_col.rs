use crate::networking::types::address_port_pair::AddressPortPair;
use crate::networking::types::data_representation::{DataRepr, DataUnit};
use crate::networking::types::host::Host;
use crate::networking::types::info_address_port_pair::InfoAddressPortPair;
use crate::report::types::search_parameters::FilterInputType;
use crate::translations::translations::{address_translation, protocol_translation};
use crate::translations::translations_2::{
    destination_translation, host_translation, source_translation,
};
use crate::translations::translations_3::{port_translation, service_translation};
use crate::translations::translations_5::program_translation;
use crate::translations::types::language::Language;

// total width: 1358.0

const LARGE_COL_WIDTH: f32 = 221.0;
const MEDIUM_COL_WIDTH: f32 = 125.0;
const SMALL_COL_WIDTH: f32 = 95.0;

const LARGE_COL_MAX_CHARS: usize = 25;
const MEDIUM_COL_MAX_CHARS: usize = 14;
const SMALL_COL_MAX_CHARS: usize = 10;

#[derive(Eq, PartialEq)]
pub enum ReportCol {
    SrcIp,
    SrcPort,
    DstIp,
    DstPort,
    Proto,
    Service,
    /// Remote host: reverse-DNS name, or the network operator (AS) when there is none
    Host,
    /// Local program that owns the connection
    Program,
    Data,
}

impl ReportCol {
    pub(crate) const ALL: [ReportCol; 9] = [
        ReportCol::SrcIp,
        ReportCol::SrcPort,
        ReportCol::DstIp,
        ReportCol::DstPort,
        ReportCol::Proto,
        ReportCol::Service,
        ReportCol::Host,
        ReportCol::Program,
        ReportCol::Data,
    ];

    /// Width of the whole table when the host column gets its full width
    pub(crate) const TABLE_WIDTH: f32 =
        5.0 * SMALL_COL_WIDTH + 3.0 * LARGE_COL_WIDTH + MEDIUM_COL_WIDTH;

    pub(crate) fn get_title(&self, language: Language, data_unit: DataUnit) -> String {
        match self {
            ReportCol::SrcIp | ReportCol::DstIp => address_translation(language).to_string(),
            ReportCol::SrcPort | ReportCol::DstPort => port_translation(language).to_string(),
            ReportCol::Proto => protocol_translation(language).to_string(),
            ReportCol::Service => service_translation(language).to_string(),
            ReportCol::Host => host_translation(language).to_string(),
            ReportCol::Program => program_translation(language).to_string(),
            ReportCol::Data => data_unit.get_label(language).to_string(),
        }
    }

    pub(crate) fn get_title_direction_info(&self, language: Language) -> String {
        match self {
            // the narrow port columns fit "Port (src)" but not "Port (source)"
            ReportCol::SrcPort if language == Language::EN => " (src)".to_string(),
            ReportCol::DstPort if language == Language::EN => " (dst)".to_string(),
            ReportCol::SrcIp | ReportCol::SrcPort => {
                format!(" ({})", source_translation(language).to_lowercase())
            }
            ReportCol::DstIp | ReportCol::DstPort => {
                format!(" ({})", destination_translation(language).to_lowercase())
            }
            _ => String::new(),
        }
    }

    pub(crate) fn get_value(
        &self,
        key: &AddressPortPair,
        val: &InfoAddressPortPair,
        data_repr: DataRepr,
        resolved: Option<&(String, Host)>,
    ) -> String {
        match self {
            ReportCol::SrcIp => key.src_ip.to_string(),
            ReportCol::SrcPort => {
                if let Some(port) = key.src_port {
                    port.to_string()
                } else {
                    "-".to_string()
                }
            }
            ReportCol::DstIp => key.dst_ip.to_string(),
            ReportCol::DstPort => {
                if let Some(port) = key.dst_port {
                    port.to_string()
                } else {
                    "-".to_string()
                }
            }
            ReportCol::Proto => key.protocol.to_string(),
            ReportCol::Service => val.service.to_string(),
            ReportCol::Host => match resolved {
                Some((rdns, host)) if rdns.parse::<std::net::IpAddr>().is_err() => rdns.clone(),
                Some((_, host)) if !host.asn.name.is_empty() => host.asn.name.clone(),
                Some(_) => "-".to_string(),
                None => "…".to_string(),
            },
            ReportCol::Program => val.program.to_string(),
            ReportCol::Data => data_repr.formatted_string(val.transmitted_data(data_repr)),
        }
    }

    /// Column width; the host column takes whatever room is left, so the table fits
    /// narrower windows and larger text sizes
    pub(crate) fn get_width(&self) -> iced::Length {
        match self {
            ReportCol::Host => iced::Length::Fill,
            ReportCol::SrcIp | ReportCol::DstIp => iced::Length::Fixed(LARGE_COL_WIDTH),
            ReportCol::Program => iced::Length::Fixed(MEDIUM_COL_WIDTH),
            _ => iced::Length::Fixed(SMALL_COL_WIDTH),
        }
    }

    pub(crate) fn get_max_chars(&self, language_opt: Option<Language>) -> usize {
        let reduction_factor = if [Language::JA, Language::KO, Language::ZH, Language::ZH_TW]
            .contains(&language_opt.unwrap_or(Language::EN))
        {
            2
        } else {
            1
        };
        match self {
            ReportCol::SrcIp | ReportCol::DstIp | ReportCol::Host => {
                LARGE_COL_MAX_CHARS / reduction_factor
            }
            ReportCol::Program => MEDIUM_COL_MAX_CHARS / reduction_factor,
            _ => SMALL_COL_MAX_CHARS / reduction_factor,
        }
    }

    pub(crate) fn get_filter_input_type(&self) -> FilterInputType {
        match self {
            ReportCol::SrcIp => FilterInputType::AddressSrc,
            ReportCol::DstIp => FilterInputType::AddressDst,
            ReportCol::SrcPort => FilterInputType::PortSrc,
            ReportCol::DstPort => FilterInputType::PortDst,
            ReportCol::Proto => FilterInputType::Proto,
            ReportCol::Service => FilterInputType::Service,
            // display-only columns: filtered with the domain / AS / program filters above
            ReportCol::Host => FilterInputType::Domain,
            ReportCol::Program => FilterInputType::Program,
            ReportCol::Data => FilterInputType::Country, // just to not panic...
        }
    }
}
