#include "Enclave_t.h"

#include "sgx_trts.h" /* for sgx_ocalloc, sgx_is_outside_enclave */
#include "sgx_lfence.h" /* for sgx_lfence */

#include <errno.h>
#include <mbusafecrt.h> /* for memcpy_s etc */
#include <stdlib.h> /* for malloc/free etc */

#define CHECK_REF_POINTER(ptr, siz) do {	\
	if (!(ptr) || ! sgx_is_outside_enclave((ptr), (siz)))	\
		return SGX_ERROR_INVALID_PARAMETER;\
} while (0)

#define CHECK_UNIQUE_POINTER(ptr, siz) do {	\
	if ((ptr) && ! sgx_is_outside_enclave((ptr), (siz)))	\
		return SGX_ERROR_INVALID_PARAMETER;\
} while (0)

#define CHECK_ENCLAVE_POINTER(ptr, siz) do {	\
	if ((ptr) && ! sgx_is_within_enclave((ptr), (siz)))	\
		return SGX_ERROR_INVALID_PARAMETER;\
} while (0)

#define ADD_ASSIGN_OVERFLOW(a, b) (	\
	((a) += (b)) < (b)	\
)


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

#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable: 4127)
#pragma warning(disable: 4200)
#pragma warning(disable: 4090)
#endif

static sgx_status_t SGX_CDECL sgx_ecall_train(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_train_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_train_t* ms = SGX_CAST(ms_ecall_train_t*, pms);
	ms_ecall_train_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_train_t), ms, sizeof(ms_ecall_train_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	double* _tmp_X = __in_ms.ms_X;
	int _tmp_n_total = __in_ms.ms_n_total;
	size_t _len_X = _tmp_n_total * sizeof(double);
	double* _in_X = NULL;
	int* _tmp_y = __in_ms.ms_y;
	int _tmp_n_samples = __in_ms.ms_n_samples;
	size_t _len_y = _tmp_n_samples * sizeof(int);
	int* _in_y = NULL;

	if (sizeof(*_tmp_X) != 0 &&
		(size_t)_tmp_n_total > (SIZE_MAX / sizeof(*_tmp_X))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_y) != 0 &&
		(size_t)_tmp_n_samples > (SIZE_MAX / sizeof(*_tmp_y))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	CHECK_UNIQUE_POINTER(_tmp_X, _len_X);
	CHECK_UNIQUE_POINTER(_tmp_y, _len_y);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_X != NULL && _len_X != 0) {
		if ( _len_X % sizeof(*_tmp_X) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_X = (double*)malloc(_len_X);
		if (_in_X == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_X, _len_X, _tmp_X, _len_X)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	if (_tmp_y != NULL && _len_y != 0) {
		if ( _len_y % sizeof(*_tmp_y) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_y = (int*)malloc(_len_y);
		if (_in_y == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_y, _len_y, _tmp_y, _len_y)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	ecall_train(_in_X, _in_y, _tmp_n_samples, __in_ms.ms_n_features, _tmp_n_total, __in_ms.ms_learning_rate, __in_ms.ms_n_iterations);

err:
	if (_in_X) free(_in_X);
	if (_in_y) free(_in_y);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_predict(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_predict_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_predict_t* ms = SGX_CAST(ms_ecall_predict_t*, pms);
	ms_ecall_predict_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_predict_t), ms, sizeof(ms_ecall_predict_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	double* _tmp_X = __in_ms.ms_X;
	int _tmp_n_total = __in_ms.ms_n_total;
	size_t _len_X = _tmp_n_total * sizeof(double);
	double* _in_X = NULL;
	int* _tmp_y = __in_ms.ms_y;
	int _tmp_n_samples = __in_ms.ms_n_samples;
	size_t _len_y = _tmp_n_samples * sizeof(int);
	int* _in_y = NULL;
	double _in_retval;

	if (sizeof(*_tmp_X) != 0 &&
		(size_t)_tmp_n_total > (SIZE_MAX / sizeof(*_tmp_X))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_y) != 0 &&
		(size_t)_tmp_n_samples > (SIZE_MAX / sizeof(*_tmp_y))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	CHECK_UNIQUE_POINTER(_tmp_X, _len_X);
	CHECK_UNIQUE_POINTER(_tmp_y, _len_y);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_X != NULL && _len_X != 0) {
		if ( _len_X % sizeof(*_tmp_X) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_X = (double*)malloc(_len_X);
		if (_in_X == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_X, _len_X, _tmp_X, _len_X)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	if (_tmp_y != NULL && _len_y != 0) {
		if ( _len_y % sizeof(*_tmp_y) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_y = (int*)malloc(_len_y);
		if (_in_y == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_y, _len_y, _tmp_y, _len_y)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	_in_retval = ecall_predict(_in_X, _in_y, _tmp_n_samples, __in_ms.ms_n_features, _tmp_n_total);
	if (memcpy_verw_s(&ms->ms_retval, sizeof(ms->ms_retval), &_in_retval, sizeof(_in_retval))) {
		status = SGX_ERROR_UNEXPECTED;
		goto err;
	}

err:
	if (_in_X) free(_in_X);
	if (_in_y) free(_in_y);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_get_weights(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_get_weights_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_get_weights_t* ms = SGX_CAST(ms_ecall_get_weights_t*, pms);
	ms_ecall_get_weights_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_get_weights_t), ms, sizeof(ms_ecall_get_weights_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	double* _tmp_weights = __in_ms.ms_weights;
	int _tmp_n_features = __in_ms.ms_n_features;
	size_t _len_weights = _tmp_n_features * sizeof(double);
	double* _in_weights = NULL;
	double* _tmp_bias = __in_ms.ms_bias;
	size_t _len_bias = sizeof(double);
	double* _in_bias = NULL;

	if (sizeof(*_tmp_weights) != 0 &&
		(size_t)_tmp_n_features > (SIZE_MAX / sizeof(*_tmp_weights))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	CHECK_UNIQUE_POINTER(_tmp_weights, _len_weights);
	CHECK_UNIQUE_POINTER(_tmp_bias, _len_bias);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_weights != NULL && _len_weights != 0) {
		if ( _len_weights % sizeof(*_tmp_weights) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		if ((_in_weights = (double*)malloc(_len_weights)) == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		memset((void*)_in_weights, 0, _len_weights);
	}
	if (_tmp_bias != NULL && _len_bias != 0) {
		if ( _len_bias % sizeof(*_tmp_bias) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		if ((_in_bias = (double*)malloc(_len_bias)) == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		memset((void*)_in_bias, 0, _len_bias);
	}
	ecall_get_weights(_in_weights, _tmp_n_features, _in_bias);
	if (_in_weights) {
		if (memcpy_verw_s(_tmp_weights, _len_weights, _in_weights, _len_weights)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}
	}
	if (_in_bias) {
		if (memcpy_verw_s(_tmp_bias, _len_bias, _in_bias, _len_bias)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}
	}

err:
	if (_in_weights) free(_in_weights);
	if (_in_bias) free(_in_bias);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_rf_train(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_rf_train_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_rf_train_t* ms = SGX_CAST(ms_ecall_rf_train_t*, pms);
	ms_ecall_rf_train_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_rf_train_t), ms, sizeof(ms_ecall_rf_train_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	double* _tmp_X = __in_ms.ms_X;
	int _tmp_n_total = __in_ms.ms_n_total;
	size_t _len_X = _tmp_n_total * sizeof(double);
	double* _in_X = NULL;
	int* _tmp_y = __in_ms.ms_y;
	int _tmp_n_samples = __in_ms.ms_n_samples;
	size_t _len_y = _tmp_n_samples * sizeof(int);
	int* _in_y = NULL;

	if (sizeof(*_tmp_X) != 0 &&
		(size_t)_tmp_n_total > (SIZE_MAX / sizeof(*_tmp_X))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_y) != 0 &&
		(size_t)_tmp_n_samples > (SIZE_MAX / sizeof(*_tmp_y))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	CHECK_UNIQUE_POINTER(_tmp_X, _len_X);
	CHECK_UNIQUE_POINTER(_tmp_y, _len_y);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_X != NULL && _len_X != 0) {
		if ( _len_X % sizeof(*_tmp_X) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_X = (double*)malloc(_len_X);
		if (_in_X == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_X, _len_X, _tmp_X, _len_X)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	if (_tmp_y != NULL && _len_y != 0) {
		if ( _len_y % sizeof(*_tmp_y) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_y = (int*)malloc(_len_y);
		if (_in_y == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_y, _len_y, _tmp_y, _len_y)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	ecall_rf_train(_in_X, _in_y, _tmp_n_samples, __in_ms.ms_n_features, _tmp_n_total, __in_ms.ms_n_trees, __in_ms.ms_max_depth);

err:
	if (_in_X) free(_in_X);
	if (_in_y) free(_in_y);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_rf_predict(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_rf_predict_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_rf_predict_t* ms = SGX_CAST(ms_ecall_rf_predict_t*, pms);
	ms_ecall_rf_predict_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_rf_predict_t), ms, sizeof(ms_ecall_rf_predict_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	double* _tmp_X = __in_ms.ms_X;
	int _tmp_n_total = __in_ms.ms_n_total;
	size_t _len_X = _tmp_n_total * sizeof(double);
	double* _in_X = NULL;
	int* _tmp_y = __in_ms.ms_y;
	int _tmp_n_samples = __in_ms.ms_n_samples;
	size_t _len_y = _tmp_n_samples * sizeof(int);
	int* _in_y = NULL;
	double _in_retval;

	if (sizeof(*_tmp_X) != 0 &&
		(size_t)_tmp_n_total > (SIZE_MAX / sizeof(*_tmp_X))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_y) != 0 &&
		(size_t)_tmp_n_samples > (SIZE_MAX / sizeof(*_tmp_y))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	CHECK_UNIQUE_POINTER(_tmp_X, _len_X);
	CHECK_UNIQUE_POINTER(_tmp_y, _len_y);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_X != NULL && _len_X != 0) {
		if ( _len_X % sizeof(*_tmp_X) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_X = (double*)malloc(_len_X);
		if (_in_X == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_X, _len_X, _tmp_X, _len_X)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	if (_tmp_y != NULL && _len_y != 0) {
		if ( _len_y % sizeof(*_tmp_y) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_y = (int*)malloc(_len_y);
		if (_in_y == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_y, _len_y, _tmp_y, _len_y)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	_in_retval = ecall_rf_predict(_in_X, _in_y, _tmp_n_samples, __in_ms.ms_n_features, _tmp_n_total);
	if (memcpy_verw_s(&ms->ms_retval, sizeof(ms->ms_retval), &_in_retval, sizeof(_in_retval))) {
		status = SGX_ERROR_UNEXPECTED;
		goto err;
	}

err:
	if (_in_X) free(_in_X);
	if (_in_y) free(_in_y);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_mlp_train(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_mlp_train_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_mlp_train_t* ms = SGX_CAST(ms_ecall_mlp_train_t*, pms);
	ms_ecall_mlp_train_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_mlp_train_t), ms, sizeof(ms_ecall_mlp_train_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	double* _tmp_X = __in_ms.ms_X;
	int _tmp_n_total = __in_ms.ms_n_total;
	size_t _len_X = _tmp_n_total * sizeof(double);
	double* _in_X = NULL;
	int* _tmp_y = __in_ms.ms_y;
	int _tmp_n_samples = __in_ms.ms_n_samples;
	size_t _len_y = _tmp_n_samples * sizeof(int);
	int* _in_y = NULL;

	if (sizeof(*_tmp_X) != 0 &&
		(size_t)_tmp_n_total > (SIZE_MAX / sizeof(*_tmp_X))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_y) != 0 &&
		(size_t)_tmp_n_samples > (SIZE_MAX / sizeof(*_tmp_y))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	CHECK_UNIQUE_POINTER(_tmp_X, _len_X);
	CHECK_UNIQUE_POINTER(_tmp_y, _len_y);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_X != NULL && _len_X != 0) {
		if ( _len_X % sizeof(*_tmp_X) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_X = (double*)malloc(_len_X);
		if (_in_X == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_X, _len_X, _tmp_X, _len_X)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	if (_tmp_y != NULL && _len_y != 0) {
		if ( _len_y % sizeof(*_tmp_y) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_y = (int*)malloc(_len_y);
		if (_in_y == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_y, _len_y, _tmp_y, _len_y)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	ecall_mlp_train(_in_X, _in_y, _tmp_n_samples, __in_ms.ms_n_features, _tmp_n_total, __in_ms.ms_n_hidden, __in_ms.ms_learning_rate, __in_ms.ms_n_epochs);

err:
	if (_in_X) free(_in_X);
	if (_in_y) free(_in_y);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_mlp_predict(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_mlp_predict_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_mlp_predict_t* ms = SGX_CAST(ms_ecall_mlp_predict_t*, pms);
	ms_ecall_mlp_predict_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_mlp_predict_t), ms, sizeof(ms_ecall_mlp_predict_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	double* _tmp_X = __in_ms.ms_X;
	int _tmp_n_total = __in_ms.ms_n_total;
	size_t _len_X = _tmp_n_total * sizeof(double);
	double* _in_X = NULL;
	int* _tmp_y = __in_ms.ms_y;
	int _tmp_n_samples = __in_ms.ms_n_samples;
	size_t _len_y = _tmp_n_samples * sizeof(int);
	int* _in_y = NULL;
	double _in_retval;

	if (sizeof(*_tmp_X) != 0 &&
		(size_t)_tmp_n_total > (SIZE_MAX / sizeof(*_tmp_X))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_y) != 0 &&
		(size_t)_tmp_n_samples > (SIZE_MAX / sizeof(*_tmp_y))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	CHECK_UNIQUE_POINTER(_tmp_X, _len_X);
	CHECK_UNIQUE_POINTER(_tmp_y, _len_y);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_X != NULL && _len_X != 0) {
		if ( _len_X % sizeof(*_tmp_X) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_X = (double*)malloc(_len_X);
		if (_in_X == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_X, _len_X, _tmp_X, _len_X)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	if (_tmp_y != NULL && _len_y != 0) {
		if ( _len_y % sizeof(*_tmp_y) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_y = (int*)malloc(_len_y);
		if (_in_y == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_y, _len_y, _tmp_y, _len_y)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	_in_retval = ecall_mlp_predict(_in_X, _in_y, _tmp_n_samples, __in_ms.ms_n_features, _tmp_n_total, __in_ms.ms_n_hidden);
	if (memcpy_verw_s(&ms->ms_retval, sizeof(ms->ms_retval), &_in_retval, sizeof(_in_retval))) {
		status = SGX_ERROR_UNEXPECTED;
		goto err;
	}

err:
	if (_in_X) free(_in_X);
	if (_in_y) free(_in_y);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_rf_debug(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_rf_debug_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_rf_debug_t* ms = SGX_CAST(ms_ecall_rf_debug_t*, pms);
	ms_ecall_rf_debug_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_rf_debug_t), ms, sizeof(ms_ecall_rf_debug_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	int* _tmp_n_trees = __in_ms.ms_n_trees;
	size_t _len_n_trees = 1 * sizeof(int);
	int* _in_n_trees = NULL;
	int* _tmp_tree0_nodes = __in_ms.ms_tree0_nodes;
	size_t _len_tree0_nodes = 1 * sizeof(int);
	int* _in_tree0_nodes = NULL;
	int* _tmp_tree0_root_feat = __in_ms.ms_tree0_root_feat;
	size_t _len_tree0_root_feat = 1 * sizeof(int);
	int* _in_tree0_root_feat = NULL;
	int* _tmp_leaf_label_0 = __in_ms.ms_leaf_label_0;
	size_t _len_leaf_label_0 = 1 * sizeof(int);
	int* _in_leaf_label_0 = NULL;
	int* _tmp_leaf_label_1 = __in_ms.ms_leaf_label_1;
	size_t _len_leaf_label_1 = 1 * sizeof(int);
	int* _in_leaf_label_1 = NULL;

	if (sizeof(*_tmp_n_trees) != 0 &&
		1 > (SIZE_MAX / sizeof(*_tmp_n_trees))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_tree0_nodes) != 0 &&
		1 > (SIZE_MAX / sizeof(*_tmp_tree0_nodes))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_tree0_root_feat) != 0 &&
		1 > (SIZE_MAX / sizeof(*_tmp_tree0_root_feat))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_leaf_label_0) != 0 &&
		1 > (SIZE_MAX / sizeof(*_tmp_leaf_label_0))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_leaf_label_1) != 0 &&
		1 > (SIZE_MAX / sizeof(*_tmp_leaf_label_1))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	CHECK_UNIQUE_POINTER(_tmp_n_trees, _len_n_trees);
	CHECK_UNIQUE_POINTER(_tmp_tree0_nodes, _len_tree0_nodes);
	CHECK_UNIQUE_POINTER(_tmp_tree0_root_feat, _len_tree0_root_feat);
	CHECK_UNIQUE_POINTER(_tmp_leaf_label_0, _len_leaf_label_0);
	CHECK_UNIQUE_POINTER(_tmp_leaf_label_1, _len_leaf_label_1);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_n_trees != NULL && _len_n_trees != 0) {
		if ( _len_n_trees % sizeof(*_tmp_n_trees) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		if ((_in_n_trees = (int*)malloc(_len_n_trees)) == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		memset((void*)_in_n_trees, 0, _len_n_trees);
	}
	if (_tmp_tree0_nodes != NULL && _len_tree0_nodes != 0) {
		if ( _len_tree0_nodes % sizeof(*_tmp_tree0_nodes) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		if ((_in_tree0_nodes = (int*)malloc(_len_tree0_nodes)) == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		memset((void*)_in_tree0_nodes, 0, _len_tree0_nodes);
	}
	if (_tmp_tree0_root_feat != NULL && _len_tree0_root_feat != 0) {
		if ( _len_tree0_root_feat % sizeof(*_tmp_tree0_root_feat) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		if ((_in_tree0_root_feat = (int*)malloc(_len_tree0_root_feat)) == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		memset((void*)_in_tree0_root_feat, 0, _len_tree0_root_feat);
	}
	if (_tmp_leaf_label_0 != NULL && _len_leaf_label_0 != 0) {
		if ( _len_leaf_label_0 % sizeof(*_tmp_leaf_label_0) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		if ((_in_leaf_label_0 = (int*)malloc(_len_leaf_label_0)) == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		memset((void*)_in_leaf_label_0, 0, _len_leaf_label_0);
	}
	if (_tmp_leaf_label_1 != NULL && _len_leaf_label_1 != 0) {
		if ( _len_leaf_label_1 % sizeof(*_tmp_leaf_label_1) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		if ((_in_leaf_label_1 = (int*)malloc(_len_leaf_label_1)) == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		memset((void*)_in_leaf_label_1, 0, _len_leaf_label_1);
	}
	ecall_rf_debug(_in_n_trees, _in_tree0_nodes, _in_tree0_root_feat, _in_leaf_label_0, _in_leaf_label_1);
	if (_in_n_trees) {
		if (memcpy_verw_s(_tmp_n_trees, _len_n_trees, _in_n_trees, _len_n_trees)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}
	}
	if (_in_tree0_nodes) {
		if (memcpy_verw_s(_tmp_tree0_nodes, _len_tree0_nodes, _in_tree0_nodes, _len_tree0_nodes)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}
	}
	if (_in_tree0_root_feat) {
		if (memcpy_verw_s(_tmp_tree0_root_feat, _len_tree0_root_feat, _in_tree0_root_feat, _len_tree0_root_feat)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}
	}
	if (_in_leaf_label_0) {
		if (memcpy_verw_s(_tmp_leaf_label_0, _len_leaf_label_0, _in_leaf_label_0, _len_leaf_label_0)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}
	}
	if (_in_leaf_label_1) {
		if (memcpy_verw_s(_tmp_leaf_label_1, _len_leaf_label_1, _in_leaf_label_1, _len_leaf_label_1)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}
	}

err:
	if (_in_n_trees) free(_in_n_trees);
	if (_in_tree0_nodes) free(_in_tree0_nodes);
	if (_in_tree0_root_feat) free(_in_tree0_root_feat);
	if (_in_leaf_label_0) free(_in_leaf_label_0);
	if (_in_leaf_label_1) free(_in_leaf_label_1);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_lnn_train(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_lnn_train_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_lnn_train_t* ms = SGX_CAST(ms_ecall_lnn_train_t*, pms);
	ms_ecall_lnn_train_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_lnn_train_t), ms, sizeof(ms_ecall_lnn_train_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	double* _tmp_X = __in_ms.ms_X;
	int _tmp_n_total = __in_ms.ms_n_total;
	size_t _len_X = _tmp_n_total * sizeof(double);
	double* _in_X = NULL;
	int* _tmp_y = __in_ms.ms_y;
	int _tmp_n_samples = __in_ms.ms_n_samples;
	size_t _len_y = _tmp_n_samples * sizeof(int);
	int* _in_y = NULL;

	if (sizeof(*_tmp_X) != 0 &&
		(size_t)_tmp_n_total > (SIZE_MAX / sizeof(*_tmp_X))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_y) != 0 &&
		(size_t)_tmp_n_samples > (SIZE_MAX / sizeof(*_tmp_y))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	CHECK_UNIQUE_POINTER(_tmp_X, _len_X);
	CHECK_UNIQUE_POINTER(_tmp_y, _len_y);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_X != NULL && _len_X != 0) {
		if ( _len_X % sizeof(*_tmp_X) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_X = (double*)malloc(_len_X);
		if (_in_X == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_X, _len_X, _tmp_X, _len_X)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	if (_tmp_y != NULL && _len_y != 0) {
		if ( _len_y % sizeof(*_tmp_y) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_y = (int*)malloc(_len_y);
		if (_in_y == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_y, _len_y, _tmp_y, _len_y)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	ecall_lnn_train(_in_X, _in_y, _tmp_n_samples, __in_ms.ms_n_features, _tmp_n_total, __in_ms.ms_n_hidden, __in_ms.ms_n_steps, __in_ms.ms_learning_rate, __in_ms.ms_n_epochs);

err:
	if (_in_X) free(_in_X);
	if (_in_y) free(_in_y);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_lnn_predict(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_lnn_predict_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_lnn_predict_t* ms = SGX_CAST(ms_ecall_lnn_predict_t*, pms);
	ms_ecall_lnn_predict_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_lnn_predict_t), ms, sizeof(ms_ecall_lnn_predict_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	double* _tmp_X = __in_ms.ms_X;
	int _tmp_n_total = __in_ms.ms_n_total;
	size_t _len_X = _tmp_n_total * sizeof(double);
	double* _in_X = NULL;
	int* _tmp_y = __in_ms.ms_y;
	int _tmp_n_samples = __in_ms.ms_n_samples;
	size_t _len_y = _tmp_n_samples * sizeof(int);
	int* _in_y = NULL;
	double _in_retval;

	if (sizeof(*_tmp_X) != 0 &&
		(size_t)_tmp_n_total > (SIZE_MAX / sizeof(*_tmp_X))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_y) != 0 &&
		(size_t)_tmp_n_samples > (SIZE_MAX / sizeof(*_tmp_y))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	CHECK_UNIQUE_POINTER(_tmp_X, _len_X);
	CHECK_UNIQUE_POINTER(_tmp_y, _len_y);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_X != NULL && _len_X != 0) {
		if ( _len_X % sizeof(*_tmp_X) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_X = (double*)malloc(_len_X);
		if (_in_X == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_X, _len_X, _tmp_X, _len_X)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	if (_tmp_y != NULL && _len_y != 0) {
		if ( _len_y % sizeof(*_tmp_y) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_y = (int*)malloc(_len_y);
		if (_in_y == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_y, _len_y, _tmp_y, _len_y)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	_in_retval = ecall_lnn_predict(_in_X, _in_y, _tmp_n_samples, __in_ms.ms_n_features, _tmp_n_total, __in_ms.ms_n_hidden, __in_ms.ms_n_steps);
	if (memcpy_verw_s(&ms->ms_retval, sizeof(ms->ms_retval), &_in_retval, sizeof(_in_retval))) {
		status = SGX_ERROR_UNEXPECTED;
		goto err;
	}

err:
	if (_in_X) free(_in_X);
	if (_in_y) free(_in_y);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_cfc_train(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_cfc_train_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_cfc_train_t* ms = SGX_CAST(ms_ecall_cfc_train_t*, pms);
	ms_ecall_cfc_train_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_cfc_train_t), ms, sizeof(ms_ecall_cfc_train_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	double* _tmp_X = __in_ms.ms_X;
	int _tmp_n_total = __in_ms.ms_n_total;
	size_t _len_X = _tmp_n_total * sizeof(double);
	double* _in_X = NULL;
	int* _tmp_y = __in_ms.ms_y;
	int _tmp_n_samples = __in_ms.ms_n_samples;
	size_t _len_y = _tmp_n_samples * sizeof(int);
	int* _in_y = NULL;

	if (sizeof(*_tmp_X) != 0 &&
		(size_t)_tmp_n_total > (SIZE_MAX / sizeof(*_tmp_X))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_y) != 0 &&
		(size_t)_tmp_n_samples > (SIZE_MAX / sizeof(*_tmp_y))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	CHECK_UNIQUE_POINTER(_tmp_X, _len_X);
	CHECK_UNIQUE_POINTER(_tmp_y, _len_y);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_X != NULL && _len_X != 0) {
		if ( _len_X % sizeof(*_tmp_X) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_X = (double*)malloc(_len_X);
		if (_in_X == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_X, _len_X, _tmp_X, _len_X)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	if (_tmp_y != NULL && _len_y != 0) {
		if ( _len_y % sizeof(*_tmp_y) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_y = (int*)malloc(_len_y);
		if (_in_y == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_y, _len_y, _tmp_y, _len_y)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	ecall_cfc_train(_in_X, _in_y, _tmp_n_samples, __in_ms.ms_n_features, _tmp_n_total, __in_ms.ms_n_hidden, __in_ms.ms_n_steps, __in_ms.ms_learning_rate, __in_ms.ms_n_epochs);

err:
	if (_in_X) free(_in_X);
	if (_in_y) free(_in_y);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_cfc_predict(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_cfc_predict_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_cfc_predict_t* ms = SGX_CAST(ms_ecall_cfc_predict_t*, pms);
	ms_ecall_cfc_predict_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_cfc_predict_t), ms, sizeof(ms_ecall_cfc_predict_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	double* _tmp_X = __in_ms.ms_X;
	int _tmp_n_total = __in_ms.ms_n_total;
	size_t _len_X = _tmp_n_total * sizeof(double);
	double* _in_X = NULL;
	int* _tmp_y = __in_ms.ms_y;
	int _tmp_n_samples = __in_ms.ms_n_samples;
	size_t _len_y = _tmp_n_samples * sizeof(int);
	int* _in_y = NULL;
	double _in_retval;

	if (sizeof(*_tmp_X) != 0 &&
		(size_t)_tmp_n_total > (SIZE_MAX / sizeof(*_tmp_X))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_y) != 0 &&
		(size_t)_tmp_n_samples > (SIZE_MAX / sizeof(*_tmp_y))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	CHECK_UNIQUE_POINTER(_tmp_X, _len_X);
	CHECK_UNIQUE_POINTER(_tmp_y, _len_y);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_X != NULL && _len_X != 0) {
		if ( _len_X % sizeof(*_tmp_X) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_X = (double*)malloc(_len_X);
		if (_in_X == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_X, _len_X, _tmp_X, _len_X)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	if (_tmp_y != NULL && _len_y != 0) {
		if ( _len_y % sizeof(*_tmp_y) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_y = (int*)malloc(_len_y);
		if (_in_y == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_y, _len_y, _tmp_y, _len_y)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	_in_retval = ecall_cfc_predict(_in_X, _in_y, _tmp_n_samples, __in_ms.ms_n_features, _tmp_n_total, __in_ms.ms_n_hidden, __in_ms.ms_n_steps);
	if (memcpy_verw_s(&ms->ms_retval, sizeof(ms->ms_retval), &_in_retval, sizeof(_in_retval))) {
		status = SGX_ERROR_UNEXPECTED;
		goto err;
	}

err:
	if (_in_X) free(_in_X);
	if (_in_y) free(_in_y);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_lstm_train_batch(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_lstm_train_batch_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_lstm_train_batch_t* ms = SGX_CAST(ms_ecall_lstm_train_batch_t*, pms);
	ms_ecall_lstm_train_batch_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_lstm_train_batch_t), ms, sizeof(ms_ecall_lstm_train_batch_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	double* _tmp_X_batch = __in_ms.ms_X_batch;
	int _tmp_n_total = __in_ms.ms_n_total;
	size_t _len_X_batch = _tmp_n_total * sizeof(double);
	double* _in_X_batch = NULL;
	double* _tmp_y_batch = __in_ms.ms_y_batch;
	int _tmp_batch_size = __in_ms.ms_batch_size;
	size_t _len_y_batch = _tmp_batch_size * sizeof(double);
	double* _in_y_batch = NULL;
	double _in_retval;

	if (sizeof(*_tmp_X_batch) != 0 &&
		(size_t)_tmp_n_total > (SIZE_MAX / sizeof(*_tmp_X_batch))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_y_batch) != 0 &&
		(size_t)_tmp_batch_size > (SIZE_MAX / sizeof(*_tmp_y_batch))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	CHECK_UNIQUE_POINTER(_tmp_X_batch, _len_X_batch);
	CHECK_UNIQUE_POINTER(_tmp_y_batch, _len_y_batch);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_X_batch != NULL && _len_X_batch != 0) {
		if ( _len_X_batch % sizeof(*_tmp_X_batch) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_X_batch = (double*)malloc(_len_X_batch);
		if (_in_X_batch == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_X_batch, _len_X_batch, _tmp_X_batch, _len_X_batch)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	if (_tmp_y_batch != NULL && _len_y_batch != 0) {
		if ( _len_y_batch % sizeof(*_tmp_y_batch) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_y_batch = (double*)malloc(_len_y_batch);
		if (_in_y_batch == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_y_batch, _len_y_batch, _tmp_y_batch, _len_y_batch)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	_in_retval = ecall_lstm_train_batch(_in_X_batch, _in_y_batch, _tmp_batch_size, __in_ms.ms_seq_len, __in_ms.ms_input_size, _tmp_n_total);
	if (memcpy_verw_s(&ms->ms_retval, sizeof(ms->ms_retval), &_in_retval, sizeof(_in_retval))) {
		status = SGX_ERROR_UNEXPECTED;
		goto err;
	}

err:
	if (_in_X_batch) free(_in_X_batch);
	if (_in_y_batch) free(_in_y_batch);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_lstm_predict_batch(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_lstm_predict_batch_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_lstm_predict_batch_t* ms = SGX_CAST(ms_ecall_lstm_predict_batch_t*, pms);
	ms_ecall_lstm_predict_batch_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_lstm_predict_batch_t), ms, sizeof(ms_ecall_lstm_predict_batch_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	double* _tmp_X_batch = __in_ms.ms_X_batch;
	int _tmp_n_total = __in_ms.ms_n_total;
	size_t _len_X_batch = _tmp_n_total * sizeof(double);
	double* _in_X_batch = NULL;
	double* _tmp_y_pred = __in_ms.ms_y_pred;
	int _tmp_batch_size = __in_ms.ms_batch_size;
	size_t _len_y_pred = _tmp_batch_size * sizeof(double);
	double* _in_y_pred = NULL;

	if (sizeof(*_tmp_X_batch) != 0 &&
		(size_t)_tmp_n_total > (SIZE_MAX / sizeof(*_tmp_X_batch))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_y_pred) != 0 &&
		(size_t)_tmp_batch_size > (SIZE_MAX / sizeof(*_tmp_y_pred))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	CHECK_UNIQUE_POINTER(_tmp_X_batch, _len_X_batch);
	CHECK_UNIQUE_POINTER(_tmp_y_pred, _len_y_pred);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_X_batch != NULL && _len_X_batch != 0) {
		if ( _len_X_batch % sizeof(*_tmp_X_batch) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_X_batch = (double*)malloc(_len_X_batch);
		if (_in_X_batch == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_X_batch, _len_X_batch, _tmp_X_batch, _len_X_batch)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	if (_tmp_y_pred != NULL && _len_y_pred != 0) {
		if ( _len_y_pred % sizeof(*_tmp_y_pred) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		if ((_in_y_pred = (double*)malloc(_len_y_pred)) == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		memset((void*)_in_y_pred, 0, _len_y_pred);
	}
	ecall_lstm_predict_batch(_in_X_batch, _in_y_pred, _tmp_batch_size, __in_ms.ms_seq_len, __in_ms.ms_input_size, _tmp_n_total);
	if (_in_y_pred) {
		if (memcpy_verw_s(_tmp_y_pred, _len_y_pred, _in_y_pred, _len_y_pred)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}
	}

err:
	if (_in_X_batch) free(_in_X_batch);
	if (_in_y_pred) free(_in_y_pred);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_cfc_train_batch(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_cfc_train_batch_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_cfc_train_batch_t* ms = SGX_CAST(ms_ecall_cfc_train_batch_t*, pms);
	ms_ecall_cfc_train_batch_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_cfc_train_batch_t), ms, sizeof(ms_ecall_cfc_train_batch_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	double* _tmp_X_batch = __in_ms.ms_X_batch;
	int _tmp_n_total = __in_ms.ms_n_total;
	size_t _len_X_batch = _tmp_n_total * sizeof(double);
	double* _in_X_batch = NULL;
	double* _tmp_y_batch = __in_ms.ms_y_batch;
	int _tmp_batch_size = __in_ms.ms_batch_size;
	size_t _len_y_batch = _tmp_batch_size * sizeof(double);
	double* _in_y_batch = NULL;
	double _in_retval;

	if (sizeof(*_tmp_X_batch) != 0 &&
		(size_t)_tmp_n_total > (SIZE_MAX / sizeof(*_tmp_X_batch))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_y_batch) != 0 &&
		(size_t)_tmp_batch_size > (SIZE_MAX / sizeof(*_tmp_y_batch))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	CHECK_UNIQUE_POINTER(_tmp_X_batch, _len_X_batch);
	CHECK_UNIQUE_POINTER(_tmp_y_batch, _len_y_batch);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_X_batch != NULL && _len_X_batch != 0) {
		if ( _len_X_batch % sizeof(*_tmp_X_batch) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_X_batch = (double*)malloc(_len_X_batch);
		if (_in_X_batch == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_X_batch, _len_X_batch, _tmp_X_batch, _len_X_batch)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	if (_tmp_y_batch != NULL && _len_y_batch != 0) {
		if ( _len_y_batch % sizeof(*_tmp_y_batch) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_y_batch = (double*)malloc(_len_y_batch);
		if (_in_y_batch == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_y_batch, _len_y_batch, _tmp_y_batch, _len_y_batch)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	_in_retval = ecall_cfc_train_batch(_in_X_batch, _in_y_batch, _tmp_batch_size, __in_ms.ms_seq_len, __in_ms.ms_input_size, _tmp_n_total);
	if (memcpy_verw_s(&ms->ms_retval, sizeof(ms->ms_retval), &_in_retval, sizeof(_in_retval))) {
		status = SGX_ERROR_UNEXPECTED;
		goto err;
	}

err:
	if (_in_X_batch) free(_in_X_batch);
	if (_in_y_batch) free(_in_y_batch);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_cfc_predict_batch(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_cfc_predict_batch_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_cfc_predict_batch_t* ms = SGX_CAST(ms_ecall_cfc_predict_batch_t*, pms);
	ms_ecall_cfc_predict_batch_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_cfc_predict_batch_t), ms, sizeof(ms_ecall_cfc_predict_batch_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	double* _tmp_X_batch = __in_ms.ms_X_batch;
	int _tmp_n_total = __in_ms.ms_n_total;
	size_t _len_X_batch = _tmp_n_total * sizeof(double);
	double* _in_X_batch = NULL;
	double* _tmp_y_pred = __in_ms.ms_y_pred;
	int _tmp_batch_size = __in_ms.ms_batch_size;
	size_t _len_y_pred = _tmp_batch_size * sizeof(double);
	double* _in_y_pred = NULL;

	if (sizeof(*_tmp_X_batch) != 0 &&
		(size_t)_tmp_n_total > (SIZE_MAX / sizeof(*_tmp_X_batch))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_y_pred) != 0 &&
		(size_t)_tmp_batch_size > (SIZE_MAX / sizeof(*_tmp_y_pred))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	CHECK_UNIQUE_POINTER(_tmp_X_batch, _len_X_batch);
	CHECK_UNIQUE_POINTER(_tmp_y_pred, _len_y_pred);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_X_batch != NULL && _len_X_batch != 0) {
		if ( _len_X_batch % sizeof(*_tmp_X_batch) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_X_batch = (double*)malloc(_len_X_batch);
		if (_in_X_batch == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_X_batch, _len_X_batch, _tmp_X_batch, _len_X_batch)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	if (_tmp_y_pred != NULL && _len_y_pred != 0) {
		if ( _len_y_pred % sizeof(*_tmp_y_pred) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		if ((_in_y_pred = (double*)malloc(_len_y_pred)) == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		memset((void*)_in_y_pred, 0, _len_y_pred);
	}
	ecall_cfc_predict_batch(_in_X_batch, _in_y_pred, _tmp_batch_size, __in_ms.ms_seq_len, __in_ms.ms_input_size, _tmp_n_total);
	if (_in_y_pred) {
		if (memcpy_verw_s(_tmp_y_pred, _len_y_pred, _in_y_pred, _len_y_pred)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}
	}

err:
	if (_in_X_batch) free(_in_X_batch);
	if (_in_y_pred) free(_in_y_pred);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_cfc_bb_train_batch(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_cfc_bb_train_batch_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_cfc_bb_train_batch_t* ms = SGX_CAST(ms_ecall_cfc_bb_train_batch_t*, pms);
	ms_ecall_cfc_bb_train_batch_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_cfc_bb_train_batch_t), ms, sizeof(ms_ecall_cfc_bb_train_batch_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	double* _tmp_X_batch = __in_ms.ms_X_batch;
	int _tmp_n_total = __in_ms.ms_n_total;
	size_t _len_X_batch = _tmp_n_total * sizeof(double);
	double* _in_X_batch = NULL;
	double* _tmp_y_batch = __in_ms.ms_y_batch;
	int _tmp_batch_size = __in_ms.ms_batch_size;
	size_t _len_y_batch = _tmp_batch_size * sizeof(double);
	double* _in_y_batch = NULL;
	double _in_retval;

	if (sizeof(*_tmp_X_batch) != 0 &&
		(size_t)_tmp_n_total > (SIZE_MAX / sizeof(*_tmp_X_batch))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_y_batch) != 0 &&
		(size_t)_tmp_batch_size > (SIZE_MAX / sizeof(*_tmp_y_batch))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	CHECK_UNIQUE_POINTER(_tmp_X_batch, _len_X_batch);
	CHECK_UNIQUE_POINTER(_tmp_y_batch, _len_y_batch);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_X_batch != NULL && _len_X_batch != 0) {
		if ( _len_X_batch % sizeof(*_tmp_X_batch) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_X_batch = (double*)malloc(_len_X_batch);
		if (_in_X_batch == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_X_batch, _len_X_batch, _tmp_X_batch, _len_X_batch)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	if (_tmp_y_batch != NULL && _len_y_batch != 0) {
		if ( _len_y_batch % sizeof(*_tmp_y_batch) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_y_batch = (double*)malloc(_len_y_batch);
		if (_in_y_batch == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_y_batch, _len_y_batch, _tmp_y_batch, _len_y_batch)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	_in_retval = ecall_cfc_bb_train_batch(_in_X_batch, _in_y_batch, _tmp_batch_size, __in_ms.ms_seq_len, __in_ms.ms_input_size, _tmp_n_total);
	if (memcpy_verw_s(&ms->ms_retval, sizeof(ms->ms_retval), &_in_retval, sizeof(_in_retval))) {
		status = SGX_ERROR_UNEXPECTED;
		goto err;
	}

err:
	if (_in_X_batch) free(_in_X_batch);
	if (_in_y_batch) free(_in_y_batch);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_cfc_bb_predict_batch(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_cfc_bb_predict_batch_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_cfc_bb_predict_batch_t* ms = SGX_CAST(ms_ecall_cfc_bb_predict_batch_t*, pms);
	ms_ecall_cfc_bb_predict_batch_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_cfc_bb_predict_batch_t), ms, sizeof(ms_ecall_cfc_bb_predict_batch_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	double* _tmp_X_batch = __in_ms.ms_X_batch;
	int _tmp_n_total = __in_ms.ms_n_total;
	size_t _len_X_batch = _tmp_n_total * sizeof(double);
	double* _in_X_batch = NULL;
	double* _tmp_y_pred = __in_ms.ms_y_pred;
	int _tmp_batch_size = __in_ms.ms_batch_size;
	size_t _len_y_pred = _tmp_batch_size * sizeof(double);
	double* _in_y_pred = NULL;

	if (sizeof(*_tmp_X_batch) != 0 &&
		(size_t)_tmp_n_total > (SIZE_MAX / sizeof(*_tmp_X_batch))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_y_pred) != 0 &&
		(size_t)_tmp_batch_size > (SIZE_MAX / sizeof(*_tmp_y_pred))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	CHECK_UNIQUE_POINTER(_tmp_X_batch, _len_X_batch);
	CHECK_UNIQUE_POINTER(_tmp_y_pred, _len_y_pred);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_X_batch != NULL && _len_X_batch != 0) {
		if ( _len_X_batch % sizeof(*_tmp_X_batch) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_X_batch = (double*)malloc(_len_X_batch);
		if (_in_X_batch == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_X_batch, _len_X_batch, _tmp_X_batch, _len_X_batch)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	if (_tmp_y_pred != NULL && _len_y_pred != 0) {
		if ( _len_y_pred % sizeof(*_tmp_y_pred) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		if ((_in_y_pred = (double*)malloc(_len_y_pred)) == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		memset((void*)_in_y_pred, 0, _len_y_pred);
	}
	ecall_cfc_bb_predict_batch(_in_X_batch, _in_y_pred, _tmp_batch_size, __in_ms.ms_seq_len, __in_ms.ms_input_size, _tmp_n_total);
	if (_in_y_pred) {
		if (memcpy_verw_s(_tmp_y_pred, _len_y_pred, _in_y_pred, _len_y_pred)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}
	}

err:
	if (_in_X_batch) free(_in_X_batch);
	if (_in_y_pred) free(_in_y_pred);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_cfc_mc_train_batch(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_cfc_mc_train_batch_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_cfc_mc_train_batch_t* ms = SGX_CAST(ms_ecall_cfc_mc_train_batch_t*, pms);
	ms_ecall_cfc_mc_train_batch_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_cfc_mc_train_batch_t), ms, sizeof(ms_ecall_cfc_mc_train_batch_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	double* _tmp_X_batch = __in_ms.ms_X_batch;
	int _tmp_n_total = __in_ms.ms_n_total;
	size_t _len_X_batch = _tmp_n_total * sizeof(double);
	double* _in_X_batch = NULL;
	int* _tmp_y_batch = __in_ms.ms_y_batch;
	int _tmp_batch_size = __in_ms.ms_batch_size;
	size_t _len_y_batch = _tmp_batch_size * sizeof(int);
	int* _in_y_batch = NULL;
	double _in_retval;

	if (sizeof(*_tmp_X_batch) != 0 &&
		(size_t)_tmp_n_total > (SIZE_MAX / sizeof(*_tmp_X_batch))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_y_batch) != 0 &&
		(size_t)_tmp_batch_size > (SIZE_MAX / sizeof(*_tmp_y_batch))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	CHECK_UNIQUE_POINTER(_tmp_X_batch, _len_X_batch);
	CHECK_UNIQUE_POINTER(_tmp_y_batch, _len_y_batch);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_X_batch != NULL && _len_X_batch != 0) {
		if ( _len_X_batch % sizeof(*_tmp_X_batch) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_X_batch = (double*)malloc(_len_X_batch);
		if (_in_X_batch == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_X_batch, _len_X_batch, _tmp_X_batch, _len_X_batch)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	if (_tmp_y_batch != NULL && _len_y_batch != 0) {
		if ( _len_y_batch % sizeof(*_tmp_y_batch) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_y_batch = (int*)malloc(_len_y_batch);
		if (_in_y_batch == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_y_batch, _len_y_batch, _tmp_y_batch, _len_y_batch)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	_in_retval = ecall_cfc_mc_train_batch(_in_X_batch, _in_y_batch, _tmp_batch_size, __in_ms.ms_seq_len, __in_ms.ms_input_size, _tmp_n_total);
	if (memcpy_verw_s(&ms->ms_retval, sizeof(ms->ms_retval), &_in_retval, sizeof(_in_retval))) {
		status = SGX_ERROR_UNEXPECTED;
		goto err;
	}

err:
	if (_in_X_batch) free(_in_X_batch);
	if (_in_y_batch) free(_in_y_batch);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_cfc_mc_predict_batch(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_cfc_mc_predict_batch_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_cfc_mc_predict_batch_t* ms = SGX_CAST(ms_ecall_cfc_mc_predict_batch_t*, pms);
	ms_ecall_cfc_mc_predict_batch_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_cfc_mc_predict_batch_t), ms, sizeof(ms_ecall_cfc_mc_predict_batch_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	double* _tmp_X_batch = __in_ms.ms_X_batch;
	int _tmp_n_total = __in_ms.ms_n_total;
	size_t _len_X_batch = _tmp_n_total * sizeof(double);
	double* _in_X_batch = NULL;
	double* _tmp_y_probs = __in_ms.ms_y_probs;
	int _tmp_probs_total = __in_ms.ms_probs_total;
	size_t _len_y_probs = _tmp_probs_total * sizeof(double);
	double* _in_y_probs = NULL;

	if (sizeof(*_tmp_X_batch) != 0 &&
		(size_t)_tmp_n_total > (SIZE_MAX / sizeof(*_tmp_X_batch))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_y_probs) != 0 &&
		(size_t)_tmp_probs_total > (SIZE_MAX / sizeof(*_tmp_y_probs))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	CHECK_UNIQUE_POINTER(_tmp_X_batch, _len_X_batch);
	CHECK_UNIQUE_POINTER(_tmp_y_probs, _len_y_probs);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_X_batch != NULL && _len_X_batch != 0) {
		if ( _len_X_batch % sizeof(*_tmp_X_batch) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_X_batch = (double*)malloc(_len_X_batch);
		if (_in_X_batch == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_X_batch, _len_X_batch, _tmp_X_batch, _len_X_batch)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	if (_tmp_y_probs != NULL && _len_y_probs != 0) {
		if ( _len_y_probs % sizeof(*_tmp_y_probs) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		if ((_in_y_probs = (double*)malloc(_len_y_probs)) == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		memset((void*)_in_y_probs, 0, _len_y_probs);
	}
	ecall_cfc_mc_predict_batch(_in_X_batch, _in_y_probs, __in_ms.ms_batch_size, __in_ms.ms_seq_len, __in_ms.ms_input_size, _tmp_n_total, _tmp_probs_total);
	if (_in_y_probs) {
		if (memcpy_verw_s(_tmp_y_probs, _len_y_probs, _in_y_probs, _len_y_probs)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}
	}

err:
	if (_in_X_batch) free(_in_X_batch);
	if (_in_y_probs) free(_in_y_probs);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_cfc_mc_dp_train_batch(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_cfc_mc_dp_train_batch_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_cfc_mc_dp_train_batch_t* ms = SGX_CAST(ms_ecall_cfc_mc_dp_train_batch_t*, pms);
	ms_ecall_cfc_mc_dp_train_batch_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_cfc_mc_dp_train_batch_t), ms, sizeof(ms_ecall_cfc_mc_dp_train_batch_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	double* _tmp_X_batch = __in_ms.ms_X_batch;
	int _tmp_n_total = __in_ms.ms_n_total;
	size_t _len_X_batch = _tmp_n_total * sizeof(double);
	double* _in_X_batch = NULL;
	int* _tmp_y_batch = __in_ms.ms_y_batch;
	int _tmp_batch_size = __in_ms.ms_batch_size;
	size_t _len_y_batch = _tmp_batch_size * sizeof(int);
	int* _in_y_batch = NULL;
	double _in_retval;

	if (sizeof(*_tmp_X_batch) != 0 &&
		(size_t)_tmp_n_total > (SIZE_MAX / sizeof(*_tmp_X_batch))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_y_batch) != 0 &&
		(size_t)_tmp_batch_size > (SIZE_MAX / sizeof(*_tmp_y_batch))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	CHECK_UNIQUE_POINTER(_tmp_X_batch, _len_X_batch);
	CHECK_UNIQUE_POINTER(_tmp_y_batch, _len_y_batch);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_X_batch != NULL && _len_X_batch != 0) {
		if ( _len_X_batch % sizeof(*_tmp_X_batch) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_X_batch = (double*)malloc(_len_X_batch);
		if (_in_X_batch == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_X_batch, _len_X_batch, _tmp_X_batch, _len_X_batch)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	if (_tmp_y_batch != NULL && _len_y_batch != 0) {
		if ( _len_y_batch % sizeof(*_tmp_y_batch) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_y_batch = (int*)malloc(_len_y_batch);
		if (_in_y_batch == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_y_batch, _len_y_batch, _tmp_y_batch, _len_y_batch)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	_in_retval = ecall_cfc_mc_dp_train_batch(_in_X_batch, _in_y_batch, _tmp_batch_size, __in_ms.ms_seq_len, __in_ms.ms_input_size, _tmp_n_total);
	if (memcpy_verw_s(&ms->ms_retval, sizeof(ms->ms_retval), &_in_retval, sizeof(_in_retval))) {
		status = SGX_ERROR_UNEXPECTED;
		goto err;
	}

err:
	if (_in_X_batch) free(_in_X_batch);
	if (_in_y_batch) free(_in_y_batch);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_cfc_bb_mc_train_batch(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_cfc_bb_mc_train_batch_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_cfc_bb_mc_train_batch_t* ms = SGX_CAST(ms_ecall_cfc_bb_mc_train_batch_t*, pms);
	ms_ecall_cfc_bb_mc_train_batch_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_cfc_bb_mc_train_batch_t), ms, sizeof(ms_ecall_cfc_bb_mc_train_batch_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	double* _tmp_X_batch = __in_ms.ms_X_batch;
	int _tmp_n_total = __in_ms.ms_n_total;
	size_t _len_X_batch = _tmp_n_total * sizeof(double);
	double* _in_X_batch = NULL;
	int* _tmp_y_batch = __in_ms.ms_y_batch;
	int _tmp_batch_size = __in_ms.ms_batch_size;
	size_t _len_y_batch = _tmp_batch_size * sizeof(int);
	int* _in_y_batch = NULL;
	double _in_retval;

	if (sizeof(*_tmp_X_batch) != 0 &&
		(size_t)_tmp_n_total > (SIZE_MAX / sizeof(*_tmp_X_batch))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_y_batch) != 0 &&
		(size_t)_tmp_batch_size > (SIZE_MAX / sizeof(*_tmp_y_batch))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	CHECK_UNIQUE_POINTER(_tmp_X_batch, _len_X_batch);
	CHECK_UNIQUE_POINTER(_tmp_y_batch, _len_y_batch);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_X_batch != NULL && _len_X_batch != 0) {
		if ( _len_X_batch % sizeof(*_tmp_X_batch) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_X_batch = (double*)malloc(_len_X_batch);
		if (_in_X_batch == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_X_batch, _len_X_batch, _tmp_X_batch, _len_X_batch)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	if (_tmp_y_batch != NULL && _len_y_batch != 0) {
		if ( _len_y_batch % sizeof(*_tmp_y_batch) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_y_batch = (int*)malloc(_len_y_batch);
		if (_in_y_batch == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_y_batch, _len_y_batch, _tmp_y_batch, _len_y_batch)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	_in_retval = ecall_cfc_bb_mc_train_batch(_in_X_batch, _in_y_batch, _tmp_batch_size, __in_ms.ms_seq_len, __in_ms.ms_input_size, _tmp_n_total);
	if (memcpy_verw_s(&ms->ms_retval, sizeof(ms->ms_retval), &_in_retval, sizeof(_in_retval))) {
		status = SGX_ERROR_UNEXPECTED;
		goto err;
	}

err:
	if (_in_X_batch) free(_in_X_batch);
	if (_in_y_batch) free(_in_y_batch);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_cfc_bb_mc_predict_batch(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_cfc_bb_mc_predict_batch_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_cfc_bb_mc_predict_batch_t* ms = SGX_CAST(ms_ecall_cfc_bb_mc_predict_batch_t*, pms);
	ms_ecall_cfc_bb_mc_predict_batch_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_cfc_bb_mc_predict_batch_t), ms, sizeof(ms_ecall_cfc_bb_mc_predict_batch_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	double* _tmp_X_batch = __in_ms.ms_X_batch;
	int _tmp_n_total = __in_ms.ms_n_total;
	size_t _len_X_batch = _tmp_n_total * sizeof(double);
	double* _in_X_batch = NULL;
	double* _tmp_y_probs = __in_ms.ms_y_probs;
	int _tmp_probs_total = __in_ms.ms_probs_total;
	size_t _len_y_probs = _tmp_probs_total * sizeof(double);
	double* _in_y_probs = NULL;

	if (sizeof(*_tmp_X_batch) != 0 &&
		(size_t)_tmp_n_total > (SIZE_MAX / sizeof(*_tmp_X_batch))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	if (sizeof(*_tmp_y_probs) != 0 &&
		(size_t)_tmp_probs_total > (SIZE_MAX / sizeof(*_tmp_y_probs))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	CHECK_UNIQUE_POINTER(_tmp_X_batch, _len_X_batch);
	CHECK_UNIQUE_POINTER(_tmp_y_probs, _len_y_probs);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_X_batch != NULL && _len_X_batch != 0) {
		if ( _len_X_batch % sizeof(*_tmp_X_batch) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		_in_X_batch = (double*)malloc(_len_X_batch);
		if (_in_X_batch == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_X_batch, _len_X_batch, _tmp_X_batch, _len_X_batch)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	if (_tmp_y_probs != NULL && _len_y_probs != 0) {
		if ( _len_y_probs % sizeof(*_tmp_y_probs) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		if ((_in_y_probs = (double*)malloc(_len_y_probs)) == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		memset((void*)_in_y_probs, 0, _len_y_probs);
	}
	ecall_cfc_bb_mc_predict_batch(_in_X_batch, _in_y_probs, __in_ms.ms_batch_size, __in_ms.ms_seq_len, __in_ms.ms_input_size, _tmp_n_total, _tmp_probs_total);
	if (_in_y_probs) {
		if (memcpy_verw_s(_tmp_y_probs, _len_y_probs, _in_y_probs, _len_y_probs)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}
	}

err:
	if (_in_X_batch) free(_in_X_batch);
	if (_in_y_probs) free(_in_y_probs);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_lstm_init(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_lstm_init_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_lstm_init_t* ms = SGX_CAST(ms_ecall_lstm_init_t*, pms);
	ms_ecall_lstm_init_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_lstm_init_t), ms, sizeof(ms_ecall_lstm_init_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	sgx_status_t _in_retval;


	_in_retval = ecall_lstm_init(__in_ms.ms_input_size, __in_ms.ms_hidden_size, __in_ms.ms_seq_len, __in_ms.ms_learning_rate);
	if (memcpy_verw_s(&ms->ms_retval, sizeof(ms->ms_retval), &_in_retval, sizeof(_in_retval))) {
		status = SGX_ERROR_UNEXPECTED;
		goto err;
	}

err:
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_cfc_init(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_cfc_init_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_cfc_init_t* ms = SGX_CAST(ms_ecall_cfc_init_t*, pms);
	ms_ecall_cfc_init_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_cfc_init_t), ms, sizeof(ms_ecall_cfc_init_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	sgx_status_t _in_retval;


	_in_retval = ecall_cfc_init(__in_ms.ms_input_size, __in_ms.ms_hidden_size, __in_ms.ms_seq_len, __in_ms.ms_learning_rate);
	if (memcpy_verw_s(&ms->ms_retval, sizeof(ms->ms_retval), &_in_retval, sizeof(_in_retval))) {
		status = SGX_ERROR_UNEXPECTED;
		goto err;
	}

err:
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_cfc_bb_init(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_cfc_bb_init_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_cfc_bb_init_t* ms = SGX_CAST(ms_ecall_cfc_bb_init_t*, pms);
	ms_ecall_cfc_bb_init_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_cfc_bb_init_t), ms, sizeof(ms_ecall_cfc_bb_init_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	sgx_status_t _in_retval;


	_in_retval = ecall_cfc_bb_init(__in_ms.ms_input_size, __in_ms.ms_backbone_size, __in_ms.ms_hidden_size, __in_ms.ms_seq_len, __in_ms.ms_learning_rate);
	if (memcpy_verw_s(&ms->ms_retval, sizeof(ms->ms_retval), &_in_retval, sizeof(_in_retval))) {
		status = SGX_ERROR_UNEXPECTED;
		goto err;
	}

err:
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_cfc_mc_init(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_cfc_mc_init_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_cfc_mc_init_t* ms = SGX_CAST(ms_ecall_cfc_mc_init_t*, pms);
	ms_ecall_cfc_mc_init_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_cfc_mc_init_t), ms, sizeof(ms_ecall_cfc_mc_init_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	sgx_status_t _in_retval;


	_in_retval = ecall_cfc_mc_init(__in_ms.ms_input_size, __in_ms.ms_hidden_size, __in_ms.ms_seq_len, __in_ms.ms_n_classes, __in_ms.ms_learning_rate);
	if (memcpy_verw_s(&ms->ms_retval, sizeof(ms->ms_retval), &_in_retval, sizeof(_in_retval))) {
		status = SGX_ERROR_UNEXPECTED;
		goto err;
	}

err:
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_cfc_mc_dp_init(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_cfc_mc_dp_init_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_cfc_mc_dp_init_t* ms = SGX_CAST(ms_ecall_cfc_mc_dp_init_t*, pms);
	ms_ecall_cfc_mc_dp_init_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_cfc_mc_dp_init_t), ms, sizeof(ms_ecall_cfc_mc_dp_init_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	sgx_status_t _in_retval;


	_in_retval = ecall_cfc_mc_dp_init(__in_ms.ms_input_size, __in_ms.ms_hidden_size, __in_ms.ms_seq_len, __in_ms.ms_n_classes, __in_ms.ms_learning_rate, __in_ms.ms_clip_C, __in_ms.ms_noise_sigma);
	if (memcpy_verw_s(&ms->ms_retval, sizeof(ms->ms_retval), &_in_retval, sizeof(_in_retval))) {
		status = SGX_ERROR_UNEXPECTED;
		goto err;
	}

err:
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_cfc_bb_mc_init(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_cfc_bb_mc_init_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_cfc_bb_mc_init_t* ms = SGX_CAST(ms_ecall_cfc_bb_mc_init_t*, pms);
	ms_ecall_cfc_bb_mc_init_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_cfc_bb_mc_init_t), ms, sizeof(ms_ecall_cfc_bb_mc_init_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	sgx_status_t _in_retval;


	_in_retval = ecall_cfc_bb_mc_init(__in_ms.ms_input_size, __in_ms.ms_backbone_size, __in_ms.ms_hidden_size, __in_ms.ms_seq_len, __in_ms.ms_n_classes, __in_ms.ms_learning_rate);
	if (memcpy_verw_s(&ms->ms_retval, sizeof(ms->ms_retval), &_in_retval, sizeof(_in_retval))) {
		status = SGX_ERROR_UNEXPECTED;
		goto err;
	}

err:
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_create_report(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_create_report_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_create_report_t* ms = SGX_CAST(ms_ecall_create_report_t*, pms);
	ms_ecall_create_report_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_create_report_t), ms, sizeof(ms_ecall_create_report_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	const sgx_target_info_t* _tmp_target_info = __in_ms.ms_target_info;
	size_t _len_target_info = sizeof(sgx_target_info_t);
	sgx_target_info_t* _in_target_info = NULL;
	sgx_report_t* _tmp_report = __in_ms.ms_report;
	size_t _len_report = sizeof(sgx_report_t);
	sgx_report_t* _in_report = NULL;
	sgx_status_t _in_retval;

	CHECK_UNIQUE_POINTER(_tmp_target_info, _len_target_info);
	CHECK_UNIQUE_POINTER(_tmp_report, _len_report);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_target_info != NULL && _len_target_info != 0) {
		_in_target_info = (sgx_target_info_t*)malloc(_len_target_info);
		if (_in_target_info == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		if (memcpy_s(_in_target_info, _len_target_info, _tmp_target_info, _len_target_info)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}

	}
	if (_tmp_report != NULL && _len_report != 0) {
		if ((_in_report = (sgx_report_t*)malloc(_len_report)) == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		memset((void*)_in_report, 0, _len_report);
	}
	_in_retval = ecall_create_report((const sgx_target_info_t*)_in_target_info, _in_report);
	if (memcpy_verw_s(&ms->ms_retval, sizeof(ms->ms_retval), &_in_retval, sizeof(_in_retval))) {
		status = SGX_ERROR_UNEXPECTED;
		goto err;
	}
	if (_in_report) {
		if (memcpy_verw_s(_tmp_report, _len_report, _in_report, _len_report)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}
	}

err:
	if (_in_target_info) free(_in_target_info);
	if (_in_report) free(_in_report);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_get_mrenclave(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_get_mrenclave_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_get_mrenclave_t* ms = SGX_CAST(ms_ecall_get_mrenclave_t*, pms);
	ms_ecall_get_mrenclave_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_get_mrenclave_t), ms, sizeof(ms_ecall_get_mrenclave_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	uint8_t* _tmp_mrenclave = __in_ms.ms_mrenclave;
	size_t _len_mrenclave = 32 * sizeof(uint8_t);
	uint8_t* _in_mrenclave = NULL;
	sgx_status_t _in_retval;

	if (sizeof(*_tmp_mrenclave) != 0 &&
		32 > (SIZE_MAX / sizeof(*_tmp_mrenclave))) {
		return SGX_ERROR_INVALID_PARAMETER;
	}

	CHECK_UNIQUE_POINTER(_tmp_mrenclave, _len_mrenclave);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_mrenclave != NULL && _len_mrenclave != 0) {
		if ( _len_mrenclave % sizeof(*_tmp_mrenclave) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		if ((_in_mrenclave = (uint8_t*)malloc(_len_mrenclave)) == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		memset((void*)_in_mrenclave, 0, _len_mrenclave);
	}
	_in_retval = ecall_get_mrenclave(_in_mrenclave);
	if (memcpy_verw_s(&ms->ms_retval, sizeof(ms->ms_retval), &_in_retval, sizeof(_in_retval))) {
		status = SGX_ERROR_UNEXPECTED;
		goto err;
	}
	if (_in_mrenclave) {
		if (memcpy_verw_s(_tmp_mrenclave, _len_mrenclave, _in_mrenclave, _len_mrenclave)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}
	}

err:
	if (_in_mrenclave) free(_in_mrenclave);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_malloc_free(void* pms)
{
	sgx_status_t status = SGX_SUCCESS;
	if (pms != NULL) return SGX_ERROR_INVALID_PARAMETER;
	ecall_malloc_free();
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_sgx_cpuid(void* pms)
{
	CHECK_REF_POINTER(pms, sizeof(ms_ecall_sgx_cpuid_t));
	//
	// fence after pointer checks
	//
	sgx_lfence();
	ms_ecall_sgx_cpuid_t* ms = SGX_CAST(ms_ecall_sgx_cpuid_t*, pms);
	ms_ecall_sgx_cpuid_t __in_ms;
	if (memcpy_s(&__in_ms, sizeof(ms_ecall_sgx_cpuid_t), ms, sizeof(ms_ecall_sgx_cpuid_t))) {
		return SGX_ERROR_UNEXPECTED;
	}
	sgx_status_t status = SGX_SUCCESS;
	int* _tmp_cpuinfo = __in_ms.ms_cpuinfo;
	size_t _len_cpuinfo = 4 * sizeof(int);
	int* _in_cpuinfo = NULL;

	CHECK_UNIQUE_POINTER(_tmp_cpuinfo, _len_cpuinfo);

	//
	// fence after pointer checks
	//
	sgx_lfence();

	if (_tmp_cpuinfo != NULL && _len_cpuinfo != 0) {
		if ( _len_cpuinfo % sizeof(*_tmp_cpuinfo) != 0)
		{
			status = SGX_ERROR_INVALID_PARAMETER;
			goto err;
		}
		if ((_in_cpuinfo = (int*)malloc(_len_cpuinfo)) == NULL) {
			status = SGX_ERROR_OUT_OF_MEMORY;
			goto err;
		}

		memset((void*)_in_cpuinfo, 0, _len_cpuinfo);
	}
	ecall_sgx_cpuid(_in_cpuinfo, __in_ms.ms_leaf);
	if (_in_cpuinfo) {
		if (memcpy_verw_s(_tmp_cpuinfo, _len_cpuinfo, _in_cpuinfo, _len_cpuinfo)) {
			status = SGX_ERROR_UNEXPECTED;
			goto err;
		}
	}

err:
	if (_in_cpuinfo) free(_in_cpuinfo);
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_exception(void* pms)
{
	sgx_status_t status = SGX_SUCCESS;
	if (pms != NULL) return SGX_ERROR_INVALID_PARAMETER;
	ecall_exception();
	return status;
}

static sgx_status_t SGX_CDECL sgx_ecall_map(void* pms)
{
	sgx_status_t status = SGX_SUCCESS;
	if (pms != NULL) return SGX_ERROR_INVALID_PARAMETER;
	ecall_map();
	return status;
}

SGX_EXTERNC const struct {
	size_t nr_ecall;
	struct {void* call_addr; uint8_t is_priv; uint8_t is_switchless;} ecall_table[35];
} g_ecall_table = {
	35,
	{
		{(void*)(uintptr_t)sgx_ecall_train, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_predict, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_get_weights, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_rf_train, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_rf_predict, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_mlp_train, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_mlp_predict, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_rf_debug, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_lnn_train, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_lnn_predict, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_cfc_train, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_cfc_predict, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_lstm_train_batch, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_lstm_predict_batch, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_cfc_train_batch, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_cfc_predict_batch, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_cfc_bb_train_batch, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_cfc_bb_predict_batch, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_cfc_mc_train_batch, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_cfc_mc_predict_batch, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_cfc_mc_dp_train_batch, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_cfc_bb_mc_train_batch, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_cfc_bb_mc_predict_batch, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_lstm_init, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_cfc_init, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_cfc_bb_init, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_cfc_mc_init, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_cfc_mc_dp_init, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_cfc_bb_mc_init, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_create_report, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_get_mrenclave, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_malloc_free, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_sgx_cpuid, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_exception, 0, 0},
		{(void*)(uintptr_t)sgx_ecall_map, 0, 0},
	}
};

SGX_EXTERNC const struct {
	size_t nr_ocall;
	uint8_t entry_table[2][35];
} g_dyn_entry_table = {
	2,
	{
		{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, },
		{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, },
	}
};


sgx_status_t SGX_CDECL ocall_print_string(const char* str)
{
	sgx_status_t status = SGX_SUCCESS;
	size_t _len_str = str ? strlen(str) + 1 : 0;

	ms_ocall_print_string_t* ms = NULL;
	size_t ocalloc_size = sizeof(ms_ocall_print_string_t);
	void *__tmp = NULL;


	CHECK_ENCLAVE_POINTER(str, _len_str);

	if (ADD_ASSIGN_OVERFLOW(ocalloc_size, (str != NULL) ? _len_str : 0))
		return SGX_ERROR_INVALID_PARAMETER;

	__tmp = sgx_ocalloc(ocalloc_size);
	if (__tmp == NULL) {
		sgx_ocfree();
		return SGX_ERROR_UNEXPECTED;
	}
	ms = (ms_ocall_print_string_t*)__tmp;
	__tmp = (void *)((size_t)__tmp + sizeof(ms_ocall_print_string_t));
	ocalloc_size -= sizeof(ms_ocall_print_string_t);

	if (str != NULL) {
		if (memcpy_verw_s(&ms->ms_str, sizeof(const char*), &__tmp, sizeof(const char*))) {
			sgx_ocfree();
			return SGX_ERROR_UNEXPECTED;
		}
		if (_len_str % sizeof(*str) != 0) {
			sgx_ocfree();
			return SGX_ERROR_INVALID_PARAMETER;
		}
		if (memcpy_verw_s(__tmp, ocalloc_size, str, _len_str)) {
			sgx_ocfree();
			return SGX_ERROR_UNEXPECTED;
		}
		__tmp = (void *)((size_t)__tmp + _len_str);
		ocalloc_size -= _len_str;
	} else {
		ms->ms_str = NULL;
	}

	status = sgx_ocall(0, ms);

	if (status == SGX_SUCCESS) {
	}
	sgx_ocfree();
	return status;
}

sgx_status_t SGX_CDECL sgx_oc_cpuidex(int cpuinfo[4], int leaf, int subleaf)
{
	sgx_status_t status = SGX_SUCCESS;
	size_t _len_cpuinfo = 4 * sizeof(int);

	ms_sgx_oc_cpuidex_t* ms = NULL;
	size_t ocalloc_size = sizeof(ms_sgx_oc_cpuidex_t);
	void *__tmp = NULL;

	void *__tmp_cpuinfo = NULL;

	CHECK_ENCLAVE_POINTER(cpuinfo, _len_cpuinfo);

	if (ADD_ASSIGN_OVERFLOW(ocalloc_size, (cpuinfo != NULL) ? _len_cpuinfo : 0))
		return SGX_ERROR_INVALID_PARAMETER;

	__tmp = sgx_ocalloc(ocalloc_size);
	if (__tmp == NULL) {
		sgx_ocfree();
		return SGX_ERROR_UNEXPECTED;
	}
	ms = (ms_sgx_oc_cpuidex_t*)__tmp;
	__tmp = (void *)((size_t)__tmp + sizeof(ms_sgx_oc_cpuidex_t));
	ocalloc_size -= sizeof(ms_sgx_oc_cpuidex_t);

	if (cpuinfo != NULL) {
		if (memcpy_verw_s(&ms->ms_cpuinfo, sizeof(int*), &__tmp, sizeof(int*))) {
			sgx_ocfree();
			return SGX_ERROR_UNEXPECTED;
		}
		__tmp_cpuinfo = __tmp;
		if (_len_cpuinfo % sizeof(*cpuinfo) != 0) {
			sgx_ocfree();
			return SGX_ERROR_INVALID_PARAMETER;
		}
		memset_verw(__tmp_cpuinfo, 0, _len_cpuinfo);
		__tmp = (void *)((size_t)__tmp + _len_cpuinfo);
		ocalloc_size -= _len_cpuinfo;
	} else {
		ms->ms_cpuinfo = NULL;
	}

	if (memcpy_verw_s(&ms->ms_leaf, sizeof(ms->ms_leaf), &leaf, sizeof(leaf))) {
		sgx_ocfree();
		return SGX_ERROR_UNEXPECTED;
	}

	if (memcpy_verw_s(&ms->ms_subleaf, sizeof(ms->ms_subleaf), &subleaf, sizeof(subleaf))) {
		sgx_ocfree();
		return SGX_ERROR_UNEXPECTED;
	}

	status = sgx_ocall(1, ms);

	if (status == SGX_SUCCESS) {
		if (cpuinfo) {
			if (memcpy_s((void*)cpuinfo, _len_cpuinfo, __tmp_cpuinfo, _len_cpuinfo)) {
				sgx_ocfree();
				return SGX_ERROR_UNEXPECTED;
			}
		}
	}
	sgx_ocfree();
	return status;
}

#ifdef _MSC_VER
#pragma warning(pop)
#endif
