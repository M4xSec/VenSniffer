use crate::Sniffer;
use crate::networking::manage_packets::get_address_to_lookup;
use crate::networking::types::address_port_pair::AddressPortPair;
use crate::networking::types::data_info::DataInfo;
use crate::networking::types::info_address_port_pair::InfoAddressPortPair;
use std::cmp::min;

/// Return the elements that satisfy the search constraints and belong to the given page,
/// and the total number of elements which satisfy the search constraints,
/// with their packets, in-bytes, and out-bytes count
pub fn get_searched_entries(
    sniffer: &Sniffer,
) -> (
    Vec<(&AddressPortPair, &InfoAddressPortPair)>,
    usize,
    DataInfo,
) {
    let mut agglomerate = DataInfo::default();
    let favorites = &sniffer.conf.favorites;
    // the Inspect table shows its own snapshot, refreshed on its own clock (see `InspectView`)
    let mut all_results: Vec<(&AddressPortPair, &InfoAddressPortPair)> = sniffer
        .inspect_view
        .map
        .iter()
        .filter(|(key, value)| {
            let address_to_lookup = &get_address_to_lookup(key, value.traffic_direction);
            let r_dns_host = sniffer.addresses_resolved.get(address_to_lookup);
            // is this a favorite host?
            let is_favorite_host = if let Some(e) = r_dns_host {
                favorites.contains_host(&e.1)
            } else {
                false
            };
            // is this a favorite service?
            let is_favorite_service = favorites.contains_service(&value.service);
            // is this a favorite program?
            let is_favorite_program = if sniffer.program_lookup.is_some() {
                favorites.contains_program(&value.program)
            } else {
                false
            };
            let is_favorite = is_favorite_host || is_favorite_service || is_favorite_program;
            sniffer
                .search
                .match_entry(key, value, r_dns_host, is_favorite)
        })
        .map(|(key, val)| {
            agglomerate.refresh(val.data_info());
            (key, val)
        })
        .collect();

    // ties (e.g. connections that started together) are broken by the connection itself,
    // so rows keep their place between refreshes instead of following hash-map order
    all_results.sort_by(|&(key_a, a), &(key_b, b)| {
        a.compare(b, sniffer.conf.report_sort_type, sniffer.conf.data_repr)
            .then_with(|| a.initial_timestamp.cmp(&b.initial_timestamp))
            .then_with(|| key_a.sort_key().cmp(&key_b.sort_key()))
    });

    let page = effective_page(sniffer.page_number, all_results.len());
    let upper_bound = min(page * 30, all_results.len());

    (
        all_results
            .get((page - 1) * 30..upper_bound)
            .unwrap_or_default()
            .to_vec(),
        all_results.len(),
        agglomerate,
    )
}

/// Page actually shown: the requested one, or the last page if the results shrank below it
pub fn effective_page(page_number: usize, results: usize) -> usize {
    page_number.clamp(1, results.div_ceil(30).max(1))
}
