# relay_certificate_vectors.json: written here, read byte for byte by the relay and a serving node;
# relay_certificate_v2_vectors.json, version 2's (pp-specs contracts/relay/CERTIFICATE_V2.md), the same way. The test
# links the network-free target alone: code of it that calls into the rest of core/net fails to link here.
# provider_receipt_vectors.json, the provider receipt's (pp-specs contracts/relay/PROVIDER_RECEIPT.md): its
# committed-file check skips until the pinned tag has it.
pp_core_add_lib_folder_tests(
  pp_core_net_cert
  pp_core_net_certificate_test
  PRIVATE_DEFINITIONS
    PP_RELAY_CERTIFICATE_VECTORS_PATH="${PP_SPECS_VECTORS_DIR}/relay_certificate_vectors.json"
    PP_RELAY_CERTIFICATE_V2_VECTORS_PATH="${PP_SPECS_VECTORS_DIR}/relay_certificate_v2_vectors.json"
    PP_PROVIDER_RECEIPT_VECTORS_PATH="${PP_SPECS_VECTORS_DIR}/provider_receipt_vectors.json")

# Fuzz targets of the certificate and record readers anyone can send to (CS027; docs/FUZZ.md). Certificates are about
# 10 KB, a record with its signature about 5 KB.
pp_core_add_fuzz_target(relay_certificate LINK pp_core_net_cert MAX_LEN 32768 RUNS 5000)
pp_core_add_fuzz_target(node_relay_records LINK pp_core_net_cert MAX_LEN 16384)
pp_core_add_fuzz_target(provider_receipt LINK pp_core_net_cert MAX_LEN 32768)
# Files and links the user opens or pastes (docs/FUZZ.md, the third group).
pp_core_add_fuzz_target(relay_origin LINK pp_core_net_cert)
