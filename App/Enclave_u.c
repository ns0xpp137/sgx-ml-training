#include "Enclave_u.h"
#include <errno.h>

typedef struct ms_ecall_train_t {
	double* ms_X;
	int* ms_y;
	int ms_n_samples;
	int ms_n_features;
	int ms_n_total;
	double ms_learning_rate;
	int ms_n_iterations;
} ms_ecall_train_t;

typedef struct ms_ecall_predict_t {
	double ms_retval;
	double* ms_X;
	int* ms_y;
	int ms_n_samples;
	int ms_n_features;
	int ms_n_total;
} ms_ecall_predict_t;

typedef struct ms_ecall_get_weights_t {
	double* ms_weights;
	int ms_n_features;
	double* ms_bias;
} ms_ecall_get_weights_t;

typedef struct ms_ecall_rf_train_t {
	double* ms_X;
	int* ms_y;
	int ms_n_samples;
	int ms_n_features;
	int ms_n_total;
	int ms_n_trees;
	int ms_max_depth;
} ms_ecall_rf_train_t;

typedef struct ms_ecall_rf_predict_t {
	double ms_retval;
	double* ms_X;
	int* ms_y;
	int ms_n_samples;
	int ms_n_features;
	int ms_n_total;
} ms_ecall_rf_predict_t;

typedef struct ms_ecall_mlp_train_t {
	double* ms_X;
	int* ms_y;
	int ms_n_samples;
	int ms_n_features;
	int ms_n_total;
	int ms_n_hidden;
	double ms_learning_rate;
	int ms_n_epochs;
} ms_ecall_mlp_train_t;

typedef struct ms_ecall_mlp_predict_t {
	double ms_retval;
	double* ms_X;
	int* ms_y;
	int ms_n_samples;
	int ms_n_features;
	int ms_n_total;
	int ms_n_hidden;
} ms_ecall_mlp_predict_t;

typedef struct ms_ecall_rf_debug_t {
	int* ms_n_trees;
	int* ms_tree0_nodes;
	int* ms_tree0_root_feat;
	int* ms_leaf_label_0;
	int* ms_leaf_label_1;
} ms_ecall_rf_debug_t;

typedef struct ms_ecall_lnn_train_t {
	double* ms_X;
	int* ms_y;
	int ms_n_samples;
	int ms_n_features;
	int ms_n_total;
	int ms_n_hidden;
	int ms_n_steps;
	double ms_learning_rate;
	int ms_n_epochs;
} ms_ecall_lnn_train_t;

typedef struct ms_ecall_lnn_predict_t {
	double ms_retval;
	double* ms_X;
	int* ms_y;
	int ms_n_samples;
	int ms_n_features;
	int ms_n_total;
	int ms_n_hidden;
	int ms_n_steps;
} ms_ecall_lnn_predict_t;

typedef struct ms_ecall_cfc_train_t {
	double* ms_X;
	int* ms_y;
	int ms_n_samples;
	int ms_n_features;
	int ms_n_total;
	int ms_n_hidden;
	int ms_n_steps;
	double ms_learning_rate;
	int ms_n_epochs;
} ms_ecall_cfc_train_t;

typedef struct ms_ecall_cfc_predict_t {
	double ms_retval;
	double* ms_X;
	int* ms_y;
	int ms_n_samples;
	int ms_n_features;
	int ms_n_total;
	int ms_n_hidden;
	int ms_n_steps;
} ms_ecall_cfc_predict_t;

typedef struct ms_ecall_lstm_train_batch_t {
	double ms_retval;
	double* ms_X_batch;
	double* ms_y_batch;
	int ms_batch_size;
	int ms_seq_len;
	int ms_input_size;
	int ms_n_total;
} ms_ecall_lstm_train_batch_t;

typedef struct ms_ecall_lstm_predict_batch_t {
	double* ms_X_batch;
	double* ms_y_pred;
	int ms_batch_size;
	int ms_seq_len;
	int ms_input_size;
	int ms_n_total;
} ms_ecall_lstm_predict_batch_t;

typedef struct ms_ecall_cfc_train_batch_t {
	double ms_retval;
	double* ms_X_batch;
	double* ms_y_batch;
	int ms_batch_size;
	int ms_seq_len;
	int ms_input_size;
	int ms_n_total;
} ms_ecall_cfc_train_batch_t;

typedef struct ms_ecall_cfc_predict_batch_t {
	double* ms_X_batch;
	double* ms_y_pred;
	int ms_batch_size;
	int ms_seq_len;
	int ms_input_size;
	int ms_n_total;
} ms_ecall_cfc_predict_batch_t;

typedef struct ms_ecall_cfc_bb_train_batch_t {
	double ms_retval;
	double* ms_X_batch;
	double* ms_y_batch;
	int ms_batch_size;
	int ms_seq_len;
	int ms_input_size;
	int ms_n_total;
} ms_ecall_cfc_bb_train_batch_t;

typedef struct ms_ecall_cfc_bb_predict_batch_t {
	double* ms_X_batch;
	double* ms_y_pred;
	int ms_batch_size;
	int ms_seq_len;
	int ms_input_size;
	int ms_n_total;
} ms_ecall_cfc_bb_predict_batch_t;

typedef struct ms_ecall_cfc_mc_train_batch_t {
	double ms_retval;
	double* ms_X_batch;
	int* ms_y_batch;
	int ms_batch_size;
	int ms_seq_len;
	int ms_input_size;
	int ms_n_total;
} ms_ecall_cfc_mc_train_batch_t;

typedef struct ms_ecall_cfc_mc_predict_batch_t {
	double* ms_X_batch;
	double* ms_y_probs;
	int ms_batch_size;
	int ms_seq_len;
	int ms_input_size;
	int ms_n_total;
	int ms_probs_total;
} ms_ecall_cfc_mc_predict_batch_t;

typedef struct ms_ecall_cfc_mc_dp_train_batch_t {
	double ms_retval;
	double* ms_X_batch;
	int* ms_y_batch;
	int ms_batch_size;
	int ms_seq_len;
	int ms_input_size;
	int ms_n_total;
} ms_ecall_cfc_mc_dp_train_batch_t;

typedef struct ms_ecall_cfc_bb_mc_train_batch_t {
	double ms_retval;
	double* ms_X_batch;
	int* ms_y_batch;
	int ms_batch_size;
	int ms_seq_len;
	int ms_input_size;
	int ms_n_total;
} ms_ecall_cfc_bb_mc_train_batch_t;

typedef struct ms_ecall_cfc_bb_mc_predict_batch_t {
	double* ms_X_batch;
	double* ms_y_probs;
	int ms_batch_size;
	int ms_seq_len;
	int ms_input_size;
	int ms_n_total;
	int ms_probs_total;
} ms_ecall_cfc_bb_mc_predict_batch_t;

typedef struct ms_ecall_lstm_init_t {
	sgx_status_t ms_retval;
	int ms_input_size;
	int ms_hidden_size;
	int ms_seq_len;
	double ms_learning_rate;
} ms_ecall_lstm_init_t;

typedef struct ms_ecall_cfc_init_t {
	sgx_status_t ms_retval;
	int ms_input_size;
	int ms_hidden_size;
	int ms_seq_len;
	double ms_learning_rate;
} ms_ecall_cfc_init_t;

typedef struct ms_ecall_cfc_bb_init_t {
	sgx_status_t ms_retval;
	int ms_input_size;
	int ms_backbone_size;
	int ms_hidden_size;
	int ms_seq_len;
	double ms_learning_rate;
} ms_ecall_cfc_bb_init_t;

typedef struct ms_ecall_cfc_mc_init_t {
	sgx_status_t ms_retval;
	int ms_input_size;
	int ms_hidden_size;
	int ms_seq_len;
	int ms_n_classes;
	double ms_learning_rate;
} ms_ecall_cfc_mc_init_t;

typedef struct ms_ecall_cfc_mc_dp_init_t {
	sgx_status_t ms_retval;
	int ms_input_size;
	int ms_hidden_size;
	int ms_seq_len;
	int ms_n_classes;
	double ms_learning_rate;
	double ms_clip_C;
	double ms_noise_sigma;
} ms_ecall_cfc_mc_dp_init_t;

typedef struct ms_ecall_cfc_bb_mc_init_t {
	sgx_status_t ms_retval;
	int ms_input_size;
	int ms_backbone_size;
	int ms_hidden_size;
	int ms_seq_len;
	int ms_n_classes;
	double ms_learning_rate;
} ms_ecall_cfc_bb_mc_init_t;

typedef struct ms_ecall_create_report_t {
	sgx_status_t ms_retval;
	const sgx_target_info_t* ms_target_info;
	sgx_report_t* ms_report;
} ms_ecall_create_report_t;

typedef struct ms_ecall_get_mrenclave_t {
	sgx_status_t ms_retval;
	uint8_t* ms_mrenclave;
} ms_ecall_get_mrenclave_t;

typedef struct ms_ecall_sgx_cpuid_t {
	int* ms_cpuinfo;
	int ms_leaf;
} ms_ecall_sgx_cpuid_t;

typedef struct ms_ocall_print_string_t {
	const char* ms_str;
} ms_ocall_print_string_t;

typedef struct ms_sgx_oc_cpuidex_t {
	int* ms_cpuinfo;
	int ms_leaf;
	int ms_subleaf;
} ms_sgx_oc_cpuidex_t;

static sgx_status_t SGX_CDECL Enclave_ocall_print_string(void* pms)
{
	ms_ocall_print_string_t* ms = SGX_CAST(ms_ocall_print_string_t*, pms);
	ocall_print_string(ms->ms_str);

	return SGX_SUCCESS;
}

static sgx_status_t SGX_CDECL Enclave_sgx_oc_cpuidex(void* pms)
{
	ms_sgx_oc_cpuidex_t* ms = SGX_CAST(ms_sgx_oc_cpuidex_t*, pms);
	sgx_oc_cpuidex(ms->ms_cpuinfo, ms->ms_leaf, ms->ms_subleaf);

	return SGX_SUCCESS;
}

static const struct {
	size_t nr_ocall;
	void * func_addr[2];
} ocall_table_Enclave = {
	2,
	{
		(void*)(uintptr_t)Enclave_ocall_print_string,
		(void*)(uintptr_t)Enclave_sgx_oc_cpuidex,
	}
};

sgx_status_t ecall_train(sgx_enclave_id_t eid, double* X, int* y, int n_samples, int n_features, int n_total, double learning_rate, int n_iterations)
{
	sgx_status_t status;
	ms_ecall_train_t ms;
	ms.ms_X = X;
	ms.ms_y = y;
	ms.ms_n_samples = n_samples;
	ms.ms_n_features = n_features;
	ms.ms_n_total = n_total;
	ms.ms_learning_rate = learning_rate;
	ms.ms_n_iterations = n_iterations;
	status = sgx_ecall(eid, 0, &ocall_table_Enclave, &ms);
	return status;
}

sgx_status_t ecall_predict(sgx_enclave_id_t eid, double* retval, double* X, int* y, int n_samples, int n_features, int n_total)
{
	sgx_status_t status;
	ms_ecall_predict_t ms;
	ms.ms_X = X;
	ms.ms_y = y;
	ms.ms_n_samples = n_samples;
	ms.ms_n_features = n_features;
	ms.ms_n_total = n_total;
	status = sgx_ecall(eid, 1, &ocall_table_Enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

sgx_status_t ecall_get_weights(sgx_enclave_id_t eid, double* weights, int n_features, double* bias)
{
	sgx_status_t status;
	ms_ecall_get_weights_t ms;
	ms.ms_weights = weights;
	ms.ms_n_features = n_features;
	ms.ms_bias = bias;
	status = sgx_ecall(eid, 2, &ocall_table_Enclave, &ms);
	return status;
}

sgx_status_t ecall_rf_train(sgx_enclave_id_t eid, double* X, int* y, int n_samples, int n_features, int n_total, int n_trees, int max_depth)
{
	sgx_status_t status;
	ms_ecall_rf_train_t ms;
	ms.ms_X = X;
	ms.ms_y = y;
	ms.ms_n_samples = n_samples;
	ms.ms_n_features = n_features;
	ms.ms_n_total = n_total;
	ms.ms_n_trees = n_trees;
	ms.ms_max_depth = max_depth;
	status = sgx_ecall(eid, 3, &ocall_table_Enclave, &ms);
	return status;
}

sgx_status_t ecall_rf_predict(sgx_enclave_id_t eid, double* retval, double* X, int* y, int n_samples, int n_features, int n_total)
{
	sgx_status_t status;
	ms_ecall_rf_predict_t ms;
	ms.ms_X = X;
	ms.ms_y = y;
	ms.ms_n_samples = n_samples;
	ms.ms_n_features = n_features;
	ms.ms_n_total = n_total;
	status = sgx_ecall(eid, 4, &ocall_table_Enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

sgx_status_t ecall_mlp_train(sgx_enclave_id_t eid, double* X, int* y, int n_samples, int n_features, int n_total, int n_hidden, double learning_rate, int n_epochs)
{
	sgx_status_t status;
	ms_ecall_mlp_train_t ms;
	ms.ms_X = X;
	ms.ms_y = y;
	ms.ms_n_samples = n_samples;
	ms.ms_n_features = n_features;
	ms.ms_n_total = n_total;
	ms.ms_n_hidden = n_hidden;
	ms.ms_learning_rate = learning_rate;
	ms.ms_n_epochs = n_epochs;
	status = sgx_ecall(eid, 5, &ocall_table_Enclave, &ms);
	return status;
}

sgx_status_t ecall_mlp_predict(sgx_enclave_id_t eid, double* retval, double* X, int* y, int n_samples, int n_features, int n_total, int n_hidden)
{
	sgx_status_t status;
	ms_ecall_mlp_predict_t ms;
	ms.ms_X = X;
	ms.ms_y = y;
	ms.ms_n_samples = n_samples;
	ms.ms_n_features = n_features;
	ms.ms_n_total = n_total;
	ms.ms_n_hidden = n_hidden;
	status = sgx_ecall(eid, 6, &ocall_table_Enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

sgx_status_t ecall_rf_debug(sgx_enclave_id_t eid, int* n_trees, int* tree0_nodes, int* tree0_root_feat, int* leaf_label_0, int* leaf_label_1)
{
	sgx_status_t status;
	ms_ecall_rf_debug_t ms;
	ms.ms_n_trees = n_trees;
	ms.ms_tree0_nodes = tree0_nodes;
	ms.ms_tree0_root_feat = tree0_root_feat;
	ms.ms_leaf_label_0 = leaf_label_0;
	ms.ms_leaf_label_1 = leaf_label_1;
	status = sgx_ecall(eid, 7, &ocall_table_Enclave, &ms);
	return status;
}

sgx_status_t ecall_lnn_train(sgx_enclave_id_t eid, double* X, int* y, int n_samples, int n_features, int n_total, int n_hidden, int n_steps, double learning_rate, int n_epochs)
{
	sgx_status_t status;
	ms_ecall_lnn_train_t ms;
	ms.ms_X = X;
	ms.ms_y = y;
	ms.ms_n_samples = n_samples;
	ms.ms_n_features = n_features;
	ms.ms_n_total = n_total;
	ms.ms_n_hidden = n_hidden;
	ms.ms_n_steps = n_steps;
	ms.ms_learning_rate = learning_rate;
	ms.ms_n_epochs = n_epochs;
	status = sgx_ecall(eid, 8, &ocall_table_Enclave, &ms);
	return status;
}

sgx_status_t ecall_lnn_predict(sgx_enclave_id_t eid, double* retval, double* X, int* y, int n_samples, int n_features, int n_total, int n_hidden, int n_steps)
{
	sgx_status_t status;
	ms_ecall_lnn_predict_t ms;
	ms.ms_X = X;
	ms.ms_y = y;
	ms.ms_n_samples = n_samples;
	ms.ms_n_features = n_features;
	ms.ms_n_total = n_total;
	ms.ms_n_hidden = n_hidden;
	ms.ms_n_steps = n_steps;
	status = sgx_ecall(eid, 9, &ocall_table_Enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

sgx_status_t ecall_cfc_train(sgx_enclave_id_t eid, double* X, int* y, int n_samples, int n_features, int n_total, int n_hidden, int n_steps, double learning_rate, int n_epochs)
{
	sgx_status_t status;
	ms_ecall_cfc_train_t ms;
	ms.ms_X = X;
	ms.ms_y = y;
	ms.ms_n_samples = n_samples;
	ms.ms_n_features = n_features;
	ms.ms_n_total = n_total;
	ms.ms_n_hidden = n_hidden;
	ms.ms_n_steps = n_steps;
	ms.ms_learning_rate = learning_rate;
	ms.ms_n_epochs = n_epochs;
	status = sgx_ecall(eid, 10, &ocall_table_Enclave, &ms);
	return status;
}

sgx_status_t ecall_cfc_predict(sgx_enclave_id_t eid, double* retval, double* X, int* y, int n_samples, int n_features, int n_total, int n_hidden, int n_steps)
{
	sgx_status_t status;
	ms_ecall_cfc_predict_t ms;
	ms.ms_X = X;
	ms.ms_y = y;
	ms.ms_n_samples = n_samples;
	ms.ms_n_features = n_features;
	ms.ms_n_total = n_total;
	ms.ms_n_hidden = n_hidden;
	ms.ms_n_steps = n_steps;
	status = sgx_ecall(eid, 11, &ocall_table_Enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

sgx_status_t ecall_lstm_train_batch(sgx_enclave_id_t eid, double* retval, double* X_batch, double* y_batch, int batch_size, int seq_len, int input_size, int n_total)
{
	sgx_status_t status;
	ms_ecall_lstm_train_batch_t ms;
	ms.ms_X_batch = X_batch;
	ms.ms_y_batch = y_batch;
	ms.ms_batch_size = batch_size;
	ms.ms_seq_len = seq_len;
	ms.ms_input_size = input_size;
	ms.ms_n_total = n_total;
	status = sgx_ecall(eid, 12, &ocall_table_Enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

sgx_status_t ecall_lstm_predict_batch(sgx_enclave_id_t eid, double* X_batch, double* y_pred, int batch_size, int seq_len, int input_size, int n_total)
{
	sgx_status_t status;
	ms_ecall_lstm_predict_batch_t ms;
	ms.ms_X_batch = X_batch;
	ms.ms_y_pred = y_pred;
	ms.ms_batch_size = batch_size;
	ms.ms_seq_len = seq_len;
	ms.ms_input_size = input_size;
	ms.ms_n_total = n_total;
	status = sgx_ecall(eid, 13, &ocall_table_Enclave, &ms);
	return status;
}

sgx_status_t ecall_cfc_train_batch(sgx_enclave_id_t eid, double* retval, double* X_batch, double* y_batch, int batch_size, int seq_len, int input_size, int n_total)
{
	sgx_status_t status;
	ms_ecall_cfc_train_batch_t ms;
	ms.ms_X_batch = X_batch;
	ms.ms_y_batch = y_batch;
	ms.ms_batch_size = batch_size;
	ms.ms_seq_len = seq_len;
	ms.ms_input_size = input_size;
	ms.ms_n_total = n_total;
	status = sgx_ecall(eid, 14, &ocall_table_Enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

sgx_status_t ecall_cfc_predict_batch(sgx_enclave_id_t eid, double* X_batch, double* y_pred, int batch_size, int seq_len, int input_size, int n_total)
{
	sgx_status_t status;
	ms_ecall_cfc_predict_batch_t ms;
	ms.ms_X_batch = X_batch;
	ms.ms_y_pred = y_pred;
	ms.ms_batch_size = batch_size;
	ms.ms_seq_len = seq_len;
	ms.ms_input_size = input_size;
	ms.ms_n_total = n_total;
	status = sgx_ecall(eid, 15, &ocall_table_Enclave, &ms);
	return status;
}

sgx_status_t ecall_cfc_bb_train_batch(sgx_enclave_id_t eid, double* retval, double* X_batch, double* y_batch, int batch_size, int seq_len, int input_size, int n_total)
{
	sgx_status_t status;
	ms_ecall_cfc_bb_train_batch_t ms;
	ms.ms_X_batch = X_batch;
	ms.ms_y_batch = y_batch;
	ms.ms_batch_size = batch_size;
	ms.ms_seq_len = seq_len;
	ms.ms_input_size = input_size;
	ms.ms_n_total = n_total;
	status = sgx_ecall(eid, 16, &ocall_table_Enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

sgx_status_t ecall_cfc_bb_predict_batch(sgx_enclave_id_t eid, double* X_batch, double* y_pred, int batch_size, int seq_len, int input_size, int n_total)
{
	sgx_status_t status;
	ms_ecall_cfc_bb_predict_batch_t ms;
	ms.ms_X_batch = X_batch;
	ms.ms_y_pred = y_pred;
	ms.ms_batch_size = batch_size;
	ms.ms_seq_len = seq_len;
	ms.ms_input_size = input_size;
	ms.ms_n_total = n_total;
	status = sgx_ecall(eid, 17, &ocall_table_Enclave, &ms);
	return status;
}

sgx_status_t ecall_cfc_mc_train_batch(sgx_enclave_id_t eid, double* retval, double* X_batch, int* y_batch, int batch_size, int seq_len, int input_size, int n_total)
{
	sgx_status_t status;
	ms_ecall_cfc_mc_train_batch_t ms;
	ms.ms_X_batch = X_batch;
	ms.ms_y_batch = y_batch;
	ms.ms_batch_size = batch_size;
	ms.ms_seq_len = seq_len;
	ms.ms_input_size = input_size;
	ms.ms_n_total = n_total;
	status = sgx_ecall(eid, 18, &ocall_table_Enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

sgx_status_t ecall_cfc_mc_predict_batch(sgx_enclave_id_t eid, double* X_batch, double* y_probs, int batch_size, int seq_len, int input_size, int n_total, int probs_total)
{
	sgx_status_t status;
	ms_ecall_cfc_mc_predict_batch_t ms;
	ms.ms_X_batch = X_batch;
	ms.ms_y_probs = y_probs;
	ms.ms_batch_size = batch_size;
	ms.ms_seq_len = seq_len;
	ms.ms_input_size = input_size;
	ms.ms_n_total = n_total;
	ms.ms_probs_total = probs_total;
	status = sgx_ecall(eid, 19, &ocall_table_Enclave, &ms);
	return status;
}

sgx_status_t ecall_cfc_mc_dp_train_batch(sgx_enclave_id_t eid, double* retval, double* X_batch, int* y_batch, int batch_size, int seq_len, int input_size, int n_total)
{
	sgx_status_t status;
	ms_ecall_cfc_mc_dp_train_batch_t ms;
	ms.ms_X_batch = X_batch;
	ms.ms_y_batch = y_batch;
	ms.ms_batch_size = batch_size;
	ms.ms_seq_len = seq_len;
	ms.ms_input_size = input_size;
	ms.ms_n_total = n_total;
	status = sgx_ecall(eid, 20, &ocall_table_Enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

sgx_status_t ecall_cfc_bb_mc_train_batch(sgx_enclave_id_t eid, double* retval, double* X_batch, int* y_batch, int batch_size, int seq_len, int input_size, int n_total)
{
	sgx_status_t status;
	ms_ecall_cfc_bb_mc_train_batch_t ms;
	ms.ms_X_batch = X_batch;
	ms.ms_y_batch = y_batch;
	ms.ms_batch_size = batch_size;
	ms.ms_seq_len = seq_len;
	ms.ms_input_size = input_size;
	ms.ms_n_total = n_total;
	status = sgx_ecall(eid, 21, &ocall_table_Enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

sgx_status_t ecall_cfc_bb_mc_predict_batch(sgx_enclave_id_t eid, double* X_batch, double* y_probs, int batch_size, int seq_len, int input_size, int n_total, int probs_total)
{
	sgx_status_t status;
	ms_ecall_cfc_bb_mc_predict_batch_t ms;
	ms.ms_X_batch = X_batch;
	ms.ms_y_probs = y_probs;
	ms.ms_batch_size = batch_size;
	ms.ms_seq_len = seq_len;
	ms.ms_input_size = input_size;
	ms.ms_n_total = n_total;
	ms.ms_probs_total = probs_total;
	status = sgx_ecall(eid, 22, &ocall_table_Enclave, &ms);
	return status;
}

sgx_status_t ecall_lstm_init(sgx_enclave_id_t eid, sgx_status_t* retval, int input_size, int hidden_size, int seq_len, double learning_rate)
{
	sgx_status_t status;
	ms_ecall_lstm_init_t ms;
	ms.ms_input_size = input_size;
	ms.ms_hidden_size = hidden_size;
	ms.ms_seq_len = seq_len;
	ms.ms_learning_rate = learning_rate;
	status = sgx_ecall(eid, 23, &ocall_table_Enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

sgx_status_t ecall_cfc_init(sgx_enclave_id_t eid, sgx_status_t* retval, int input_size, int hidden_size, int seq_len, double learning_rate)
{
	sgx_status_t status;
	ms_ecall_cfc_init_t ms;
	ms.ms_input_size = input_size;
	ms.ms_hidden_size = hidden_size;
	ms.ms_seq_len = seq_len;
	ms.ms_learning_rate = learning_rate;
	status = sgx_ecall(eid, 24, &ocall_table_Enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

sgx_status_t ecall_cfc_bb_init(sgx_enclave_id_t eid, sgx_status_t* retval, int input_size, int backbone_size, int hidden_size, int seq_len, double learning_rate)
{
	sgx_status_t status;
	ms_ecall_cfc_bb_init_t ms;
	ms.ms_input_size = input_size;
	ms.ms_backbone_size = backbone_size;
	ms.ms_hidden_size = hidden_size;
	ms.ms_seq_len = seq_len;
	ms.ms_learning_rate = learning_rate;
	status = sgx_ecall(eid, 25, &ocall_table_Enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

sgx_status_t ecall_cfc_mc_init(sgx_enclave_id_t eid, sgx_status_t* retval, int input_size, int hidden_size, int seq_len, int n_classes, double learning_rate)
{
	sgx_status_t status;
	ms_ecall_cfc_mc_init_t ms;
	ms.ms_input_size = input_size;
	ms.ms_hidden_size = hidden_size;
	ms.ms_seq_len = seq_len;
	ms.ms_n_classes = n_classes;
	ms.ms_learning_rate = learning_rate;
	status = sgx_ecall(eid, 26, &ocall_table_Enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

sgx_status_t ecall_cfc_mc_dp_init(sgx_enclave_id_t eid, sgx_status_t* retval, int input_size, int hidden_size, int seq_len, int n_classes, double learning_rate, double clip_C, double noise_sigma)
{
	sgx_status_t status;
	ms_ecall_cfc_mc_dp_init_t ms;
	ms.ms_input_size = input_size;
	ms.ms_hidden_size = hidden_size;
	ms.ms_seq_len = seq_len;
	ms.ms_n_classes = n_classes;
	ms.ms_learning_rate = learning_rate;
	ms.ms_clip_C = clip_C;
	ms.ms_noise_sigma = noise_sigma;
	status = sgx_ecall(eid, 27, &ocall_table_Enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

sgx_status_t ecall_cfc_bb_mc_init(sgx_enclave_id_t eid, sgx_status_t* retval, int input_size, int backbone_size, int hidden_size, int seq_len, int n_classes, double learning_rate)
{
	sgx_status_t status;
	ms_ecall_cfc_bb_mc_init_t ms;
	ms.ms_input_size = input_size;
	ms.ms_backbone_size = backbone_size;
	ms.ms_hidden_size = hidden_size;
	ms.ms_seq_len = seq_len;
	ms.ms_n_classes = n_classes;
	ms.ms_learning_rate = learning_rate;
	status = sgx_ecall(eid, 28, &ocall_table_Enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

sgx_status_t ecall_create_report(sgx_enclave_id_t eid, sgx_status_t* retval, const sgx_target_info_t* target_info, sgx_report_t* report)
{
	sgx_status_t status;
	ms_ecall_create_report_t ms;
	ms.ms_target_info = target_info;
	ms.ms_report = report;
	status = sgx_ecall(eid, 29, &ocall_table_Enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

sgx_status_t ecall_get_mrenclave(sgx_enclave_id_t eid, sgx_status_t* retval, uint8_t* mrenclave)
{
	sgx_status_t status;
	ms_ecall_get_mrenclave_t ms;
	ms.ms_mrenclave = mrenclave;
	status = sgx_ecall(eid, 30, &ocall_table_Enclave, &ms);
	if (status == SGX_SUCCESS && retval) *retval = ms.ms_retval;
	return status;
}

sgx_status_t ecall_malloc_free(sgx_enclave_id_t eid)
{
	sgx_status_t status;
	status = sgx_ecall(eid, 31, &ocall_table_Enclave, NULL);
	return status;
}

sgx_status_t ecall_sgx_cpuid(sgx_enclave_id_t eid, int cpuinfo[4], int leaf)
{
	sgx_status_t status;
	ms_ecall_sgx_cpuid_t ms;
	ms.ms_cpuinfo = (int*)cpuinfo;
	ms.ms_leaf = leaf;
	status = sgx_ecall(eid, 32, &ocall_table_Enclave, &ms);
	return status;
}

sgx_status_t ecall_exception(sgx_enclave_id_t eid)
{
	sgx_status_t status;
	status = sgx_ecall(eid, 33, &ocall_table_Enclave, NULL);
	return status;
}

sgx_status_t ecall_map(sgx_enclave_id_t eid)
{
	sgx_status_t status;
	status = sgx_ecall(eid, 34, &ocall_table_Enclave, NULL);
	return status;
}

