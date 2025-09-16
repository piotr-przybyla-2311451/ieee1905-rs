/*
 * If not stated otherwise in this file or this component's LICENSE file the
 * following copyright and licenses apply:
 *
 * Copyright 2025 RDK Management
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
*/

#![deny(warnings)]
// External crates
use pnet::datalink::MacAddr;
use tokio::task;
use tokio::time::{interval, Duration};
use tracing::{debug, error, info, trace, warn};

// Standard library
use std::sync::Arc;

// Internal modules
use crate::cmdu::TLV;
use crate::cmdu_codec::*;
use crate::ethernet_subject_transmission::EthernetSender;
use crate::interface_manager::get_mac_address_by_interface;
use crate::task_registry::TASK_REGISTRY;
use crate::topology_manager::{Role, TopologyDatabase, UpdateType};
use crate::MessageIdGenerator;
use crate::SDU;

pub async fn cmdu_topology_discovery_transmission(
    interface: String,
    sender: Arc<EthernetSender>,
    message_id_generator: Arc<MessageIdGenerator>,
    local_al_mac_address: MacAddr,
    interface_mac_address: MacAddr,
) {
    let task_handle = task::spawn(async move {
        let mut ticker = interval(Duration::from_secs(30)); // Creates a ticker that ticks every 5 seconds

        loop {
            ticker.tick().await; // Wait for the next tick before executing the loop body

            let message_id = message_id_generator.next_id();
            trace!(interface = %interface, message_id = message_id, "Creating CMDU Topology Discovery");
            let al_mac_address = local_al_mac_address;
            let mac_address = interface_mac_address;

            // Define TLVs
            let al_mac_tlv = TLV {
                tlv_type: IEEE1905TLVType::AlMacAddress.to_u8(),
                tlv_length: 6,
                tlv_value: Some(AlMacAddress { al_mac_address }.serialize()),
            };

            let mac_address_tlv = TLV {
                tlv_type: IEEE1905TLVType::MacAddress.to_u8(),
                tlv_length: 6,
                tlv_value: Some(MacAddress { mac_address }.serialize()),
            };

            let end_of_message_tlv = TLV {
                tlv_type: IEEE1905TLVType::EndOfMessage.to_u8(),
                tlv_length: 0,
                tlv_value: None,
            };

            let mut serialized_payload: Vec<u8> = vec![];
            serialized_payload.extend(al_mac_tlv.serialize());
            serialized_payload.extend(mac_address_tlv.serialize());
            serialized_payload.extend(end_of_message_tlv.serialize());

            // Construct CMDU
            let cmdu_topology_discovery = CMDU {
                message_version: 1,
                reserved: 0,
                message_type: CMDUType::TopologyDiscovery.to_u16(),
                message_id,
                fragment: 0,
                flags: 0x80,
                payload: serialized_payload,
            };
            //TODO only size based

            let serialized_cmdu = cmdu_topology_discovery.serialize();
            debug!(
                message_id = message_id,
                ?serialized_cmdu,
                "Serialized CMDU for Topology Discovery"
            );

            let destination_mac = MacAddr::new(0x01, 0x80, 0xC2, 0x00, 0x00, 0x13); // IEEE 1905 Control Multicast Address
            let ethertype = 0x893A;

            match sender
                .send_frame(
                    destination_mac,
                    interface_mac_address,
                    ethertype,
                    &serialized_cmdu,
                )
                .await
            {
                Err(e) => {
                    error!(message_id = message_id, "Failed to send CMDU: {}", e);
                }
                Ok(()) => {
                    info!(interface = %interface, message_id = message_id, "CMDU Topology Discovery sent successfully");
                }
            }
        }
    });
    TASK_REGISTRY.lock().await.push(task_handle);
}

pub async fn cmdu_topology_query_transmission(
    interface: String,
    sender: Arc<EthernetSender>,
    message_id_generator: Arc<MessageIdGenerator>,
    local_al_mac_address: MacAddr,
    remote_al_mac_address: MacAddr,
    interface_mac_address: MacAddr,
) {
    let task_handle = task::spawn(async move {
        let message_id = message_id_generator.next_id();
        debug!(
            interface = %interface,
            message_id = message_id,
            "Creating CMDU Topology Query"
        );

        // Retrieve device data from the topology database
        let topology_db =
            TopologyDatabase::get_instance(local_al_mac_address, interface.clone()).await;
        let Some(node) = topology_db.get_device(remote_al_mac_address).await else {
            debug!(
                "Could not find node in topology database for AL_MAC={}",
                remote_al_mac_address
            );
            return;
        };

        // Clone the device data (without modifying metadata)
        let device_data = node.device_data.clone();

        // **Retrieve Destination MAC Address**
        let destination_mac = device_data.destination_mac.unwrap_or_else(|| {
            debug!(
                "Node AL_MAC={} has no destination MAC address, using default IEEE 1905 multicast",
                remote_al_mac_address
            );
            MacAddr::new(0x01, 0x80, 0xC2, 0x00, 0x00, 0x13) // Default IEEE 1905 multicast
        });

        // Define TLVs
        let al_mac_address = local_al_mac_address;

        let al_mac_tlv = TLV {
            tlv_type: IEEE1905TLVType::AlMacAddress.to_u8(),
            tlv_length: 6,
            tlv_value: Some(al_mac_address.octets().to_vec()),
        };

        let end_of_message_tlv = TLV {
            tlv_type: IEEE1905TLVType::EndOfMessage.to_u8(),
            tlv_length: 0,
            tlv_value: None,
        };
        let mut serialized_payload: Vec<u8> = vec![];
        serialized_payload.extend(al_mac_tlv.serialize());
        serialized_payload.extend(end_of_message_tlv.serialize());
        // Construct CMDU
        let cmdu_topology_query = CMDU {
            message_version: 1,
            reserved: 0,
            message_type: CMDUType::TopologyQuery.to_u16(),
            message_id,
            fragment: 0,
            flags: 0x80,
            payload: serialized_payload,
        };

        let serialized_cmdu = cmdu_topology_query.serialize();
        debug!(
            message_id = message_id,
            ?serialized_cmdu,
            "Serialized CMDU for Topology Query"
        );

        let source_mac = interface_mac_address;
        let ethertype = 0x893A; // IEEE 1905 EtherType

        // Send the CMDU via EthernetSender
        match sender
            .send_frame(destination_mac, source_mac, ethertype, &serialized_cmdu)
            .await
        {
            Err(e) => {
                error!(
                    message_id = message_id,
                    "Failed to send CMDU Topology Query: {}", e
                );
            }
            Ok(()) => {
                debug!(
                    interface = %interface,
                    message_id = message_id,
                    al_mac = %local_al_mac_address,
                    "CMDU Topology Query sent successfully"
                );

                // **Update the node's state to `QUERY_SENT` in the topology database**
                topology_db
                    .update_ieee1905_topology(
                        device_data.clone(),
                        UpdateType::QuerySent,
                        Some(message_id),
                        None,
                    )
                    .await;
                debug!(
                    "Updated topology database: AL_MAC={} set to QUERY_SENT",
                    remote_al_mac_address
                );
            }
        }
    });
    TASK_REGISTRY.lock().await.push(task_handle);
}
pub async fn cmdu_topology_response_transmission(
    interface: String,
    sender: Arc<EthernetSender>,
    local_al_mac_address: MacAddr,
    remote_al_mac_address: MacAddr,
    interface_mac_address: MacAddr,
) {
    let task_handle = task::spawn(async move {
        //let message_id = message_id_generator.next_id();
        trace!(
            interface = %interface,
            "Creating CMDU Topology Response"
        );

        // Retrieve node information from the topology database
        let topology_db =
            TopologyDatabase::get_instance(local_al_mac_address, interface.clone()).await;
        let Some(node) = topology_db.get_device(remote_al_mac_address).await else {
            warn!(
                "Could not find node in topology database for AL_MAC={}",
                remote_al_mac_address
            );
            return;
        };

        let message_id: u16 = node.metadata.message_id.unwrap_or(0);

        // Retrieve Forwarding MAC Address from Database
        let forwarding_mac_address = match node.device_data.destination_mac {
            Some(mac) => mac,
            None => {
                warn!(
                    "Node AL_MAC={} has no forwarding MAC address, using default IEEE 1905 multicast",
                    remote_al_mac_address
                );
                MacAddr::new(0x01, 0x80, 0xC2, 0x00, 0x00, 0x13) // we put all zeros
            }
        };

        // Construct DeviceInformation TLV
        let ieee1905_local_interfaces: Vec<LocalInterface> = topology_db
            .local_interface_list
            .read()
            .await
            .as_ref()
            .map(|interfaces| {
                interfaces
                    .iter()
                    .map(|iface| {
                        LocalInterface {
                            mac_address: iface.mac,
                            media_type: iface.media_type,
                            special_info: vec![], // No additional special info
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

        // Construct AL MAC TLV

        let al_mac_address: MacAddr = local_al_mac_address;
        warn!("this is the al mac I'm using {}", remote_al_mac_address);
        let al_mac_tlv = TLV {
            tlv_type: IEEE1905TLVType::AlMacAddress.to_u8(),
            tlv_length: 6,
            tlv_value: Some(al_mac_address.octets().to_vec()),
        };

        let device_information =
            DeviceInformation::new(local_al_mac_address, ieee1905_local_interfaces);
        let device_information_tlv = TLV {
            tlv_type: IEEE1905TLVType::DeviceInformation.to_u8(),
            tlv_length: device_information.serialize().len() as u16,
            tlv_value: Some(device_information.serialize()),
        };
        //TODO biridging TUPLE
        /*
        let mut bridging_tuples_list: Vec<BridgingTuple> = Vec::new();
        if let Some(ieee1905_local_interfaces) = node.device_data.local_interface_list.as_ref() {
            for iface in ieee1905_local_interfaces {
                if iface.bridging_tuple.is_some() { // Check existence without using the variable
                    if let Some(non_ieee_neighbors) = &iface.non_ieee1905_neighbors {
                        let bridging_tuple = BridgingTuple {
                            bridging_mac_count: non_ieee_neighbors.len() as u8,
                            bridging_mac_list: non_ieee_neighbors.clone(),
                        };
                        bridging_tuples_list.push(bridging_tuple);
                    }
                }
            }
        }
        */
        let ieee_neighbors_list: Vec<IEEE1905Neighbor> = {
            let mut list = Vec::new();
            let nodes = topology_db.nodes.read().await;

            for (neighbor_mac, neighbor_node) in nodes.iter() {
                if *neighbor_mac == local_al_mac_address {
                    continue; // Dont include your self as a neighbor

                    // set neighbor_flags based on metadata
                }
                let neighbor_flags = match neighbor_node.metadata.lldp_neighbor {
                    Some(true) => 0b1000_0000,
                    _ => 0b0000_0000,
                };

                list.push(IEEE1905Neighbor {
                    neighbor_al_mac: *neighbor_mac,
                    neighbor_flags,
                });
            }

            list
        };

        let ieee_neighbors_tlv = if ieee_neighbors_list.is_empty() {
            TLV {
                tlv_type: IEEE1905TLVType::Ieee1905NeighborDevices.to_u8(),
                tlv_length: 0,
                tlv_value: None,
            }
        } else {
            let ieee_neighbors = Ieee1905NeighborDevice {
                local_mac_address: interface_mac_address,
                neighborhood_list: ieee_neighbors_list,
            };
            let serialized = ieee_neighbors.serialize();
            TLV {
                tlv_type: IEEE1905TLVType::Ieee1905NeighborDevices.to_u8(),
                tlv_length: serialized.len() as u16,
                tlv_value: Some(serialized),
            }
        };

        // End of Message TLV
        let end_of_message_tlv = TLV {
            tlv_type: IEEE1905TLVType::EndOfMessage.to_u8(),
            tlv_length: 0,
            tlv_value: None,
        };

        let mut serialized_payload: Vec<u8> = vec![];
        serialized_payload.extend(al_mac_tlv.serialize());
        serialized_payload.extend(device_information_tlv.serialize());
        serialized_payload.extend(ieee_neighbors_tlv.serialize());
        serialized_payload.extend(end_of_message_tlv.serialize());

        // Construct the CMDU
        let cmdu_topology_response = CMDU {
            message_version: 1,
            reserved: 0,
            message_type: CMDUType::TopologyResponse.to_u16(),
            message_id,
            fragment: 0,
            flags: 0x80, // Not fragmented
            payload: serialized_payload,
        };

        // Serialize CMDU
        let serialized_cmdu = cmdu_topology_response.serialize();
        debug!(
            message_id = message_id,
            ?serialized_cmdu,
            "Serialized CMDU for Topology Response"
        );

        // Set destination MAC
        let destination_mac = forwarding_mac_address;
        let source_mac = interface_mac_address;
        let ethertype = 0x893A; // IEEE 1905 EtherType

        // Send the CMDU via EthernetSender
        match sender
            .send_frame(destination_mac, source_mac, ethertype, &serialized_cmdu)
            .await
        {
            Ok(()) => {
                info!(
                    interface = %interface,
                    message_id = message_id,
                    "CMDU Topology Response sent successfully"
                );

                // **Update Topology Database to RESPONSE_SENT**

                topology_db
                    .update_ieee1905_topology(
                        node.device_data.clone(),
                        UpdateType::ResponseSent,
                        Some(message_id),
                        None,
                    )
                    .await;

                info!(
                    "Topology Database updated: AL_MAC={} set to ResponseSent",
                    al_mac_address
                );
            }
            Err(e) => {
                error!(
                    message_id = message_id,
                    "Failed to send CMDU Topology Response: {}", e
                );
            }
        }
    });
    TASK_REGISTRY.lock().await.push(task_handle);
}

pub async fn cmdu_topology_notification_transmission(
    interface: String,
    sender: Arc<EthernetSender>,
    message_id_generator: Arc<MessageIdGenerator>,
    local_al_mac_address: MacAddr,
    forwarding_interface_mac: MacAddr,
) {
    let task_handle = task::spawn(async move {
        let message_id = message_id_generator.next_id();
        trace!(
            interface = %interface,
            message_id = message_id,
            "Creating CMDU Topology Notification"
        );

        info!(
            "Updated topology database: MSGId={} set to NotificationSent",
            message_id
        );

        // Define the AL MAC TLV
        let al_mac_address: MacAddr = local_al_mac_address;

        let al_mac_tlv = TLV {
            tlv_type: IEEE1905TLVType::AlMacAddress.to_u8(),
            tlv_length: 6,
            tlv_value: Some(al_mac_address.octets().to_vec()),
        };

        // Define the End of Message TLV
        let end_of_message_tlv = TLV {
            tlv_type: IEEE1905TLVType::EndOfMessage.to_u8(),
            tlv_length: 0,
            tlv_value: None,
        };

        let mut serialized_payload: Vec<u8> = vec![];
        serialized_payload.extend(al_mac_tlv.serialize());
        serialized_payload.extend(end_of_message_tlv.serialize());

        // Construct the Topology Notification CMDU
        let cmdu_topology_notification = CMDU {
            message_version: 1,
            reserved: 0,
            message_type: CMDUType::TopologyNotification.to_u16(),
            message_id,
            fragment: 0,
            flags: 0x80, // Not fragmented
            payload: serialized_payload,
        };

        // Serialize CMDU
        let serialized_cmdu = cmdu_topology_notification.serialize();
        debug!(
            message_id = message_id,
            ?serialized_cmdu,
            "Serialized CMDU for Topology Notification"
        );

        // Set IEEE 1905 multicast destination MAC
        let destination_mac = MacAddr::new(0x01, 0x80, 0xC2, 0x00, 0x00, 0x13);
        let source_mac = forwarding_interface_mac;
        let ethertype = 0x893A; // IEEE 1905 EtherType

        // Send the CMDU via EthernetSender
        match sender
            .send_frame(destination_mac, source_mac, ethertype, &serialized_cmdu)
            .await
        {
            Ok(()) => info!(
                interface = %interface,
                message_id = message_id,
                "CMDU Topology Notification sent successfully"
            ),
            Err(e) => error!(
                message_id = message_id,
                "Failed to send CMDU Topology Notification: {}", e
            ),
        }
    });
    TASK_REGISTRY.lock().await.push(task_handle);
}

pub async fn check_if_role_match(
    local_al_mac: Option<MacAddr>,
    interface_name: String,
    role: Role,
) -> bool {
    let db = TopologyDatabase::get_instance(local_al_mac.unwrap(), interface_name).await;
    if let Some(local_role) = db.get_local_role().await {
        tracing::trace!("Compare local_role {local_role:?} with {role:?}");
        let res = role == local_role;
        if res {
            tracing::trace!(
                "Role match. SAP registered as {:?} wich match intercepted role: {:?}",
                local_role,
                role
            );
        } else {
            tracing::error!(
                "Role mismatch! SAP registered as {:?} does not match intercepted role: {:?}",
                local_role,
                role
            );
        }
        res
    } else {
        tracing::error!("Local role not set in TopologyDB, should be alread set at this moment!");
        false
    }
}

pub async fn block_cmdu_for_certain_role(
    local_al_mac: Option<MacAddr>,
    interface_name: String,
    cmdu: CMDU,
) -> Option<CMDU> {
    tracing::trace!("Processing CMDU {:?}", cmdu);
    let db = TopologyDatabase::get_instance(local_al_mac.unwrap(), interface_name).await;
    let any_controller_in_topology = db.is_there_registrar_already().await;

    if !any_controller_in_topology {
        // if controller is not present in topology - do nothing
        tracing::trace!("Returning CMDU as there is no controller in topology");
        return Some(cmdu);
    }

    let local_role_controller = match db.get_local_role().await.unwrap() {
        Role::Registrar => true,
        _ => false,
    };

    // if local_role is registrar/controller block autoconfig search
    if cmdu.message_type == CMDUType::ApAutoConfigSearch.to_u16() && local_role_controller {
        tracing::warn!(
            "Becasue local role is Registrar/Controller ApAutoConfigSerch CMDU will be blocked!"
        );
        return None;
    }
    // if local_role is enrolle/agent block autconfig response
    if cmdu.message_type == CMDUType::ApAutoConfigSearch.to_u16() && !local_role_controller {
        tracing::warn!(
            "Becasue local role is Enrollee/Agent ApAutoConfigResponse CMDU will be blocked!"
        );
        return None;
    }
    None
}

pub async fn intercept_compare_and_filter_based_on_role(
    local_al_mac: Option<MacAddr>,
    interface_name: String,
    cmdu: CMDU,
) -> CMDU {
    tracing::trace!("Intercepting role to check against topology database local role");
    let mut expected_role: Option<Role> = None;

    for tlv in cmdu.clone().get_tlvs() {
        if tlv.tlv_type == IEEE1905TLVType::SearchedRole.to_u8() {
            //Registrar -- controller
            if Option::is_some(&expected_role) {
                tracing::warn!(
                    "Expected role already set to {:?} will be overwritten with Role::Registrar",
                    expected_role
                )
            }
            expected_role = Some(Role::Registrar);
            break;
        } else if tlv.tlv_type == IEEE1905TLVType::SupportedRole.to_u8() {
            //registry -- agent
            if Option::is_some(&expected_role) {
                tracing::warn!(
                    "Expected role already set to {:?} will be overwritten with Role::Enrollee",
                    expected_role
                )
            }
            expected_role = Some(Role::Enrollee);
            break;
        }
    }
    if let Some(role) = expected_role {
        let _res = check_if_role_match(local_al_mac, interface_name, role);
    }

    cmdu
}

pub async fn cmdu_from_sdu_transmission(interface: String, sender: Arc<EthernetSender>, sdu: SDU) {
    let task_handle = task::spawn(async move {
        trace!(?sdu, "Parsing CMDU from SDU payload");
        match CMDU::parse(&sdu.payload) {
            Ok((_, mut cmdu)) => {
                tracing::trace!(
                    target = "PP_DEBUG",
                    "GOT_CMDU_FROM_SDU_TRYING_TO_INTERCEPT_FILTER_BASED_ON_ROLES"
                );

                let local_al_mac = sdu.source_al_mac_address;
                cmdu = intercept_compare_and_filter_based_on_role(
                    Some(local_al_mac),
                    interface.clone(),
                    cmdu,
                )
                .await;

                let processed_cmdu =
                    block_cmdu_for_certain_role(Some(local_al_mac), interface.clone(), cmdu).await;
                if Option::is_none(&processed_cmdu) {
                    tracing::error!("CMDU blocked due to mismatch between role and message type");
                    return;
                }

                let destination_mac = if sdu.destination_al_mac_address == IEEE1905_CONTROL_ADDRESS
                {
                    trace!("Parsing CMDU from SDU payload destination mac address is IEEE1905_CONTROL_ADDRESS");
                    IEEE1905_CONTROL_ADDRESS
                } else {
                    trace!(
                        "Acquiry topology database for source al mac address {}",
                        sdu.source_al_mac_address
                    );
                    let topology_db = TopologyDatabase::get_instance(
                        sdu.source_al_mac_address,
                        interface.clone(),
                    )
                    .await;
                    trace!(
                        "Sarching for destination {} in topology database",
                        sdu.destination_al_mac_address
                    );
                    let Some(node) = topology_db.get_device(sdu.destination_al_mac_address).await
                    else {
                        tracing::warn!(
                            "No destination_mac found for AL-MAC {}",
                            sdu.source_al_mac_address
                        );
                        return;
                    };
                    match node.device_data.destination_mac {
                        Some(mac) => mac,
                        None => {
                            error!(
                                "Destination MAC address is missing for AL-MAC={}",
                                sdu.destination_al_mac_address
                            );
                            return;
                        }
                    }
                };
                let source_mac = match get_mac_address_by_interface(&interface) {
                    Some(mac) => mac,
                    None => {
                        tracing::warn!("Interface {} not found or has no MAC address", interface);
                        return;
                    }
                };
                let ethertype = 0x893A;
                let cmdu_to_send = processed_cmdu.unwrap();
                let fragments = if cmdu_to_send.total_size() > 1500 {
                    tracing::trace!(
                        "CMDU will be fragmented. CMDU total size {} max size 1500",
                        cmdu_to_send.total_size()
                    );
                    cmdu_to_send.fragment(1500)
                } else {
                    vec![cmdu_to_send]
                };
                for fragment in fragments {
                    let serialized = fragment.serialize();
                    let fragment_id = fragment.fragment;
                    tracing::trace!("Sending CMDU fragment <{serialized:?}> dstMacAddr {destination_mac:?}, src_mac {source_mac:?}, ethertype {ethertype:?}");
                    match sender
                        .send_frame(destination_mac, source_mac, ethertype, &serialized)
                        .await
                    {
                        Ok(()) => {
                            info!(fragment = fragment_id, "CMDU fragment sent")
                        }
                        Err(e) => {
                            error!(
                                fragment = fragment_id,
                                "Failed to send CMDU fragment: {}", e
                            )
                        }
                    }
                }
            }
            Err(_) => {
                error!("Failed to parse CMDU from SDU payload!");
            }
        }
    });
    TASK_REGISTRY.lock().await.push(task_handle);
}

#[cfg(test)]
mod role_tests {
    use super::*;
    use crate::cmdu_codec::{CMDUType, IEEE1905TLVType, CMDU};
    use crate::tlv_cmdu_codec::TLV;
    use crate::topology_manager::{Ieee1905DeviceData, Role, TopologyDatabase};
    use pnet::datalink::MacAddr;

    fn create_dummy_cmdu_with_tlv(tlv_type: IEEE1905TLVType) -> CMDU {
        let tlv = TLV {
            tlv_type: tlv_type.to_u8(),
            tlv_length: 0,
            tlv_value: None,
        };

        let mut payload = Vec::new();
        payload.extend(tlv.serialize());

        CMDU {
            message_version: 1,
            reserved: 0,
            message_type: CMDUType::ApAutoConfigSearch.to_u16(),
            message_id: 1,
            fragment: 0,
            flags: 0x80,
            payload,
        }
    }

    #[tokio::test]
    async fn test_check_if_role_match_true() {
        let mac = MacAddr::new(0, 0, 0, 0, 0, 1);
        let db = TopologyDatabase::get_instance(mac, "eth0".to_string()).await;
        db.set_local_role(Some(Role::Registrar)).await;

        let result = check_if_role_match(Some(mac), "eth0".to_string(), Role::Registrar).await;
        assert!(result);
    }

    #[tokio::test]
    async fn test_check_if_role_match_false() {
        let mac = MacAddr::new(0, 0, 0, 0, 0, 2);
        let db = TopologyDatabase::get_instance(mac, "eth0".to_string()).await;
        db.set_local_role(Some(Role::Enrollee)).await;

        let result = check_if_role_match(Some(mac), "eth0".to_string(), Role::Registrar).await;
        assert!(!result);
    }

    #[tokio::test]
    async fn test_block_cmdu_for_certain_role_none_blocked() {
        let mac = MacAddr::new(0, 0, 0, 0, 0, 3);
        let db = TopologyDatabase::get_instance(mac, "eth0".to_string()).await;
        db.set_local_role(Some(Role::Registrar)).await;

        // Insert a Registrar device into the topology
        let registrar_mac = MacAddr::new(0, 1, 2, 3, 4, 5);
        let device = Ieee1905DeviceData::new(registrar_mac, None, None, Some(Role::Registrar));
        db.update_ieee1905_topology(device, UpdateType::DiscoveryReceived, None, None)
            .await;

        let cmdu = CMDU {
            message_version: 1,
            reserved: 0,
            message_type: CMDUType::ApAutoConfigSearch.to_u16(),
            message_id: 1,
            fragment: 0,
            flags: 0x80,
            payload: vec![],
        };

        let result = block_cmdu_for_certain_role(Some(mac), "eth0".to_string(), cmdu.clone()).await;
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn test_intercept_compare_and_filter_based_on_role_supported_role() {
        let mac = MacAddr::new(0, 0, 0, 0, 0, 4);
        let db = TopologyDatabase::new(mac, "eth0".to_string()).await;
        db.set_local_role(Some(Role::Enrollee)).await;

        let cmdu = create_dummy_cmdu_with_tlv(IEEE1905TLVType::SupportedRole);
        let result =
            intercept_compare_and_filter_based_on_role(Some(mac), "eth0".to_string(), cmdu.clone())
                .await;
        assert_eq!(result.message_id, cmdu.message_id);
    }

    #[tokio::test]
    async fn test_intercept_compare_and_filter_based_on_role_searched_role() {
        let mac = MacAddr::new(0, 0, 0, 0, 0, 5);
        let db = TopologyDatabase::new(mac, "eth0".to_string()).await;
        db.set_local_role(Some(Role::Registrar)).await;

        let cmdu = create_dummy_cmdu_with_tlv(IEEE1905TLVType::SearchedRole);
        let result =
            intercept_compare_and_filter_based_on_role(Some(mac), "eth0".to_string(), cmdu.clone())
                .await;
        assert_eq!(result.message_id, cmdu.message_id);
    }
}
