# relay_certificate_vectors.json (release-compatibility SIGNED_FORMATS § 6): written here, read byte for byte by
# pp-relay-apis and pp-node (docs/contracts/SIGNED_EXTENSIONS.md § Vector files); relay_certificate_v2_vectors.json,
# version 2's (pp-specs contracts/relay/CERTIFICATE_V2.md), the same way. The test links the network-free target
# alone: code of it that calls into the rest of lib/net fails to link here. provider_receipt_vectors.json, the provider
# receipt's (pp-specs contracts/relay/PROVIDER_RECEIPT.md): its committed-file check skips until the pinned tag has it.
pp_browser_add_lib_folder_tests(
  pp_lib_net_certificate
  pp_browser_net_certificate_test
  PRIVATE_DEFINITIONS
    PP_RELAY_CERTIFICATE_VECTORS_PATH="${PP_SPECS_VECTORS_DIR}/relay_certificate_vectors.json"
    PP_RELAY_CERTIFICATE_V2_VECTORS_PATH="${PP_SPECS_VECTORS_DIR}/relay_certificate_v2_vectors.json"
    PP_PROVIDER_RECEIPT_VECTORS_PATH="${PP_SPECS_VECTORS_DIR}/provider_receipt_vectors.json")
