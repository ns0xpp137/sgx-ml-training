#ifndef ENCLAVE_U_H__
#define ENCLAVE_U_H__

#include <stdint.h>
#include <wchar.h>
#include <stddef.h>
#include <string.h>
#include "sgx_edger8r.h" /* for sgx_status_t etc. */

#include "sgx_report.h"

#define SGX_CAST(type, item) ((type)(item))

#ifdef __cplusplus
extern "C" {
#endif

#ifndef OCALL_PRINT_STRING_DEFINED__
#define OCALL_PRINT_STRING_DEFINED__
void SGX_UBRIDGE(SGX_NOCONVENTION, ocall_print_string, (const char* str));
#endif
#ifndef SGX_OC_CPUIDEX_DEFINED__
#define SGX_OC_CPUIDEX_DEFINED__
void SGX_UBRIDGE(SGX_CDECL, sgx_oc_cpuidex, (int cpuinfo[4], int leaf, int subleaf));
#endif

sgx_status_t ecall_train(sgx_enclave_id_t eid, double* X, int* y, int n_samples, int n_features, int n_total, double learning_rate, int n_iterations);
sgx_status_t ecall_predict(sgx_enclave_id_t eid, double* retval, double* X, int* y, int n_samples, int n_features, int n_total);
sgx_status_t ecall_get_weights(sgx_enclave_id_t eid, double* weights, int n_features, double* bias);
sgx_status_t ecall_rf_train(sgx_enclave_id_t eid, double* X, int* y, int n_samples, int n_features, int n_total, int n_trees, int max_depth);
sgx_status_t ecall_rf_predict(sgx_enclave_id_t eid, double* retval, double* X, int* y, int n_samples, int n_features, int n_total);
sgx_status_t ecall_mlp_train(sgx_enclave_id_t eid, double* X, int* y, int n_samples, int n_features, int n_total, int n_hidden, double learning_rate, int n_epochs);
sgx_status_t ecall_mlp_predict(sgx_enclave_id_t eid, double* retval, double* X, int* y, int n_samples, int n_features, int n_total, int n_hidden);
sgx_status_t ecall_rf_debug(sgx_enclave_id_t eid, int* n_trees, int* tree0_nodes, int* tree0_root_feat, int* leaf_label_0, int* leaf_label_1);
sgx_status_t ecall_lnn_train(sgx_enclave_id_t eid, double* X, int* y, int n_samples, int n_features, int n_total, int n_hidden, int n_steps, double learning_rate, int n_epochs);
sgx_status_t ecall_lnn_predict(sgx_enclave_id_t eid, double* retval, double* X, int* y, int n_samples, int n_features, int n_total, int n_hidden, int n_steps);
sgx_status_t ecall_cfc_train(sgx_enclave_id_t eid, double* X, int* y, int n_samples, int n_features, int n_total, int n_hidden, int n_steps, double learning_rate, int n_epochs);
sgx_status_t ecall_cfc_predict(sgx_enclave_id_t eid, double* retval, double* X, int* y, int n_samples, int n_features, int n_total, int n_hidden, int n_steps);
sgx_status_t ecall_lstm_train_batch(sgx_enclave_id_t eid, double* retval, double* X_batch, double* y_batch, int batch_size, int seq_len, int input_size, int n_total);
sgx_status_t ecall_lstm_predict_batch(sgx_enclave_id_t eid, double* X_batch, double* y_pred, int batch_size, int seq_len, int input_size, int n_total);
sgx_status_t ecall_cfc_train_batch(sgx_enclave_id_t eid, double* retval, double* X_batch, double* y_batch, int batch_size, int seq_len, int input_size, int n_total);
sgx_status_t ecall_cfc_predict_batch(sgx_enclave_id_t eid, double* X_batch, double* y_pred, int batch_size, int seq_len, int input_size, int n_total);
sgx_status_t ecall_cfc_bb_train_batch(sgx_enclave_id_t eid, double* retval, double* X_batch, double* y_batch, int batch_size, int seq_len, int input_size, int n_total);
sgx_status_t ecall_cfc_bb_predict_batch(sgx_enclave_id_t eid, double* X_batch, double* y_pred, int batch_size, int seq_len, int input_size, int n_total);
sgx_status_t ecall_cfc_mc_train_batch(sgx_enclave_id_t eid, double* retval, double* X_batch, int* y_batch, int batch_size, int seq_len, int input_size, int n_total);
sgx_status_t ecall_cfc_mc_predict_batch(sgx_enclave_id_t eid, double* X_batch, double* y_probs, int batch_size, int seq_len, int input_size, int n_total, int probs_total);
sgx_status_t ecall_cfc_mc_dp_train_batch(sgx_enclave_id_t eid, double* retval, double* X_batch, int* y_batch, int batch_size, int seq_len, int input_size, int n_total);
sgx_status_t ecall_cfc_bb_mc_train_batch(sgx_enclave_id_t eid, double* retval, double* X_batch, int* y_batch, int batch_size, int seq_len, int input_size, int n_total);
sgx_status_t ecall_cfc_bb_mc_predict_batch(sgx_enclave_id_t eid, double* X_batch, double* y_probs, int batch_size, int seq_len, int input_size, int n_total, int probs_total);
sgx_status_t ecall_lstm_init(sgx_enclave_id_t eid, sgx_status_t* retval, int input_size, int hidden_size, int seq_len, double learning_rate);
sgx_status_t ecall_cfc_init(sgx_enclave_id_t eid, sgx_status_t* retval, int input_size, int hidden_size, int seq_len, double learning_rate);
sgx_status_t ecall_cfc_bb_init(sgx_enclave_id_t eid, sgx_status_t* retval, int input_size, int backbone_size, int hidden_size, int seq_len, double learning_rate);
sgx_status_t ecall_cfc_mc_init(sgx_enclave_id_t eid, sgx_status_t* retval, int input_size, int hidden_size, int seq_len, int n_classes, double learning_rate);
sgx_status_t ecall_cfc_mc_dp_init(sgx_enclave_id_t eid, sgx_status_t* retval, int input_size, int hidden_size, int seq_len, int n_classes, double learning_rate, double clip_C, double noise_sigma);
sgx_status_t ecall_cfc_bb_mc_init(sgx_enclave_id_t eid, sgx_status_t* retval, int input_size, int backbone_size, int hidden_size, int seq_len, int n_classes, double learning_rate);
sgx_status_t ecall_create_report(sgx_enclave_id_t eid, sgx_status_t* retval, const sgx_target_info_t* target_info, sgx_report_t* report);
sgx_status_t ecall_get_mrenclave(sgx_enclave_id_t eid, sgx_status_t* retval, uint8_t* mrenclave);
sgx_status_t ecall_malloc_free(sgx_enclave_id_t eid);
sgx_status_t ecall_sgx_cpuid(sgx_enclave_id_t eid, int cpuinfo[4], int leaf);
sgx_status_t ecall_exception(sgx_enclave_id_t eid);
sgx_status_t ecall_map(sgx_enclave_id_t eid);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif
