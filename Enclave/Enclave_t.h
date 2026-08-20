#ifndef ENCLAVE_T_H__
#define ENCLAVE_T_H__

#include <stdint.h>
#include <wchar.h>
#include <stddef.h>
#include "sgx_edger8r.h" /* for sgx_ocall etc. */

#include "sgx_report.h"

#define SGX_CAST(type, item) ((type)(item))

#ifdef __cplusplus
extern "C" {
#endif

void ecall_train(double* X, int* y, int n_samples, int n_features, int n_total, double learning_rate, int n_iterations);
double ecall_predict(double* X, int* y, int n_samples, int n_features, int n_total);
void ecall_get_weights(double* weights, int n_features, double* bias);
void ecall_rf_train(double* X, int* y, int n_samples, int n_features, int n_total, int n_trees, int max_depth);
double ecall_rf_predict(double* X, int* y, int n_samples, int n_features, int n_total);
void ecall_mlp_train(double* X, int* y, int n_samples, int n_features, int n_total, int n_hidden, double learning_rate, int n_epochs);
double ecall_mlp_predict(double* X, int* y, int n_samples, int n_features, int n_total, int n_hidden);
void ecall_rf_debug(int* n_trees, int* tree0_nodes, int* tree0_root_feat, int* leaf_label_0, int* leaf_label_1);
void ecall_lnn_train(double* X, int* y, int n_samples, int n_features, int n_total, int n_hidden, int n_steps, double learning_rate, int n_epochs);
double ecall_lnn_predict(double* X, int* y, int n_samples, int n_features, int n_total, int n_hidden, int n_steps);
void ecall_cfc_train(double* X, int* y, int n_samples, int n_features, int n_total, int n_hidden, int n_steps, double learning_rate, int n_epochs);
double ecall_cfc_predict(double* X, int* y, int n_samples, int n_features, int n_total, int n_hidden, int n_steps);
double ecall_lstm_train_batch(double* X_batch, double* y_batch, int batch_size, int seq_len, int input_size, int n_total);
void ecall_lstm_predict_batch(double* X_batch, double* y_pred, int batch_size, int seq_len, int input_size, int n_total);
double ecall_cfc_train_batch(double* X_batch, double* y_batch, int batch_size, int seq_len, int input_size, int n_total);
void ecall_cfc_predict_batch(double* X_batch, double* y_pred, int batch_size, int seq_len, int input_size, int n_total);
double ecall_cfc_bb_train_batch(double* X_batch, double* y_batch, int batch_size, int seq_len, int input_size, int n_total);
void ecall_cfc_bb_predict_batch(double* X_batch, double* y_pred, int batch_size, int seq_len, int input_size, int n_total);
double ecall_cfc_mc_train_batch(double* X_batch, int* y_batch, int batch_size, int seq_len, int input_size, int n_total);
void ecall_cfc_mc_predict_batch(double* X_batch, double* y_probs, int batch_size, int seq_len, int input_size, int n_total, int probs_total);
double ecall_cfc_mc_dp_train_batch(double* X_batch, int* y_batch, int batch_size, int seq_len, int input_size, int n_total);
double ecall_cfc_bb_mc_train_batch(double* X_batch, int* y_batch, int batch_size, int seq_len, int input_size, int n_total);
void ecall_cfc_bb_mc_predict_batch(double* X_batch, double* y_probs, int batch_size, int seq_len, int input_size, int n_total, int probs_total);
sgx_status_t ecall_lstm_init(int input_size, int hidden_size, int seq_len, double learning_rate);
sgx_status_t ecall_cfc_init(int input_size, int hidden_size, int seq_len, double learning_rate);
sgx_status_t ecall_cfc_bb_init(int input_size, int backbone_size, int hidden_size, int seq_len, double learning_rate);
sgx_status_t ecall_cfc_mc_init(int input_size, int hidden_size, int seq_len, int n_classes, double learning_rate);
sgx_status_t ecall_cfc_mc_dp_init(int input_size, int hidden_size, int seq_len, int n_classes, double learning_rate, double clip_C, double noise_sigma);
sgx_status_t ecall_cfc_bb_mc_init(int input_size, int backbone_size, int hidden_size, int seq_len, int n_classes, double learning_rate);
sgx_status_t ecall_create_report(const sgx_target_info_t* target_info, sgx_report_t* report);
sgx_status_t ecall_get_mrenclave(uint8_t* mrenclave);
void ecall_malloc_free(void);
void ecall_sgx_cpuid(int cpuinfo[4], int leaf);
void ecall_exception(void);
void ecall_map(void);

sgx_status_t SGX_CDECL ocall_print_string(const char* str);
sgx_status_t SGX_CDECL sgx_oc_cpuidex(int cpuinfo[4], int leaf, int subleaf);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif
