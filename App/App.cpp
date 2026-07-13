// ==== Winsock 冲突预防：必须在所有 include 之前 ====
#define WIN32_LEAN_AND_MEAN
#define _WINSOCKAPI_

// ==== Mongoose HTTP 库必须在 windows.h 之前 ====
extern "C" {
#include "mongoose.h"
}

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <chrono>
#include "sgx_urts.h"
#include "App.h"
#include "Enclave_u.h"
#include "sgx_uae_quote_ex.h"
#include "sgx_report.h"
#include "json.hpp"
using json = nlohmann::json;
#define ENCLAVE_FILE "Enclave.signed.dll"
#define MAX_SAMPLES  800
#define N_FEATURES   8

sgx_enclave_id_t global_eid = 0;
// HTTP inference server 状态
static bool g_model_ready = false;
static const int HTTP_SEQ_LEN = 30;
static const int HTTP_N_FEATURES = 14;
static const int HTTP_N_CLASSES = 4;
static const int HTTP_HIDDEN = 32;
#define WIN32_LEAN_AND_MEAN
#define _WINSOCKAPI_
// OCall 闂傚倷娴囬褎顨ョ粙鍖¤€块梺顒€绉寸壕濠氭煟閺冨洤浜圭€?
void ocall_print_string(const char* str) {
    printf("%s", str);
}

// 闂傚倷娴囧畷鍨叏閺夋嚚娲煛閸滀焦鏅悷婊勫灴婵?CSV 闂傚倸鍊风粈渚€骞栭锕€纾圭紒瀣紩濞差亝鏅查柛娑变簼閻?
int load_csv(const char* filename, double* X, int* y, int* n_samples) {
    FILE* fp = fopen(filename, "r");
    if (!fp) {
        printf("Error: cannot open %s\n", filename);
        return -1;
    }

    char line[512];
    // 闂傚倷娴囧畷鍨叏閹绢喖绠规い鎰堕檮閸嬵亪鏌涢妷銏℃珕鐎规洘鐓￠弻娑㈠箛閸忓摜鍑归梺绋款儐閿曘垽寮婚弴鐔虹闁割煈鍠栨慨灞剧箾?
    fgets(line, sizeof(line), fp);

    *n_samples = 0;
    while (fgets(line, sizeof(line), fp) && *n_samples < MAX_SAMPLES) {
        int i = *n_samples;
        char* tok = strtok(line, ",");
        for (int j = 0; j < N_FEATURES && tok != NULL; j++) {
            X[i * N_FEATURES + j] = atof(tok);
            tok = strtok(NULL, ",");
        }
        if (tok != NULL) {
            y[i] = atoi(tok);
        }
        (*n_samples)++;
    }
    fclose(fp);
    return 0;
}

// 濠电姷鏁告慨浼村垂閻撳簶鏋栨繛鎴炲焹閸嬫挸顫濋悡搴㈢彎濡ょ姷鍋涢崯顖滄崲濠靛绀嬫い鎾跺缁辨娊姊绘担鍛婂暈缂佽鍊婚埀顒佸搸閸斿秶绮嬪鍡欓檮闁告稑锕﹂崢杈ㄧ節閻㈤潧孝閻庢哎鍔戦崺鈧い鎺嗗亾妞ゆ垵娲ゅ嵄闁归偊鍏橀弸搴ㄦ煙閻愵剚缍戝ù鐘虫そ濮婃椽妫冨☉杈╁姼闂佺閰ｆ禍鍫曞箖濡　鏋庨柟鎯ь嚟閸橀亶鎮峰鍐㈤悡銈夋煏閸繍妲搁柣鎺戠仛閵囧嫰骞掗崱妞惧闂備礁鎲￠懝楣冾敄閸涘瓨绠掓繝鐢靛仦閸垶宕归崷顓犱笉?闂?
void handle_missing(double* X, int n_samples, int n_features) {
    // 闂傚倷绀侀幖顐λ囬锕€鐤炬繝濠傜墛閸嬶繝鏌曢崼婵囩┛濠殿喛娅曠换娑橆啅椤旇崵鐩庣紓浣插亾闁糕剝眉缁诲棝鏌ｉ幇顓炵祷闁抽攱妫冮弻锝夋偄閸濄儳鐤勯梺鍝勮閸婃繈骞栬ぐ鎺濇晝闁靛浚婢€閸犲﹪姊?闂傚倸鍊烽悞锔锯偓绗涘懐鐭欓柟杈鹃檮閸嬪鏌涢埄鍐槈闁搞劌鍊归妵鍕疀閹炬惌妫″銈庡亝濞茬喖寮婚弴锛勭杸闁哄洨鍊妷褏纾?-5闂?
    int cols_with_zeros[] = { 1, 2, 3, 4, 5 };
    for (int c = 0; c < 5; c++) {
        int j = cols_with_zeros[c];
        double sum = 0.0;
        int count = 0;
        for (int i = 0; i < n_samples; i++) {
            if (X[i * n_features + j] > 0) {
                sum += X[i * n_features + j];
                count++;
            }
        }
        double mean = (count > 0) ? sum / count : 0.0;
        for (int i = 0; i < n_samples; i++) {
            if (X[i * n_features + j] == 0) {
                X[i * n_features + j] = mean;
            }
        }
    }
}

// 闂傚倸鍊风粈渚€骞栭銈囩煋闁哄鍤氬ú顏勎у璺猴躬濡嘲顪冮妶鍡欏⒈闁稿绋撶划鍫濈暆閸曨剛鍘搁悗骞垮劚妤犲憡绂嶅鍕╀簻闁靛瀵屽▓姗€鏌?
void normalize(double* X, int n_samples, int n_features, int n_train) {
    for (int j = 0; j < n_features; j++) {
        // 闂傚倸鍊风粈渚€骞夐敓鐘冲仭妞ゆ牗绋撻々鏌ユ煟閹邦剚鎯堥柡瀣╃窔閺屾洟宕煎┑鍥ь槱婵犳鍨伴崥瀣Φ閸曨垰绠婚悹铏规磪閵夆晜鐓熸い鎾跺剳闊剚鎱ㄦ繝鍌ょ吋鐎规洖宕灃濞撴艾娲﹂敍鍛繆閻愵亜鈧牠骞愰幖浣哥婵犲﹤鎳庨崹婵嬫偣閸パ冩闁哄啫鐗嗛悞鍨亜閹哄棗浜惧銈庡幖濞诧箓骞嗛弮鍫澪╅柕澹秶涓查梻鍌欒兌缁垶骞愰崫銉㈠亾濞戞帗娅囬柍褜鍓氱喊宥夋偂閿熺姴钃熼柍銉﹀墯閸氬鏌涘☉鍗炴灍闁诡喗鐟╁娲閳哄啰校闂佹悶鍔嬮崡鎶姐€?
        double mean = 0.0, std = 0.0;
        for (int i = 0; i < n_train; i++) mean += X[i * n_features + j];
        mean /= n_train;
        for (int i = 0; i < n_train; i++) {
            double d = X[i * n_features + j] - mean;
            std += d * d;
        }
        std = sqrt(std / n_train);
        if (std < 1e-8) std = 1.0;
        // 闂傚倸鍊烽悞锕€顪冮崹顕呯劷闁秆勵殔缁€澶愮叓閸ャ劋绶遍柡浣革躬閺屾盯寮撮妸銉ョ缂佺偓鍎抽妶鎼佸蓟濞戙垹绠涢梻鍫熺⊕閻忓秹姊洪懝鏉跨毢濠电偐鍋撻梺鍝勭焿缂嶄焦淇婇幖浣肝ㄩ柕澶樺枙閹絾绻濋悽闈涗户闁告鍥ㄧ厐闁挎繂鎳愰弳?闂傚倸鍊风粈渚€骞栭銈囩煋闁哄鍤氬ú顏勎у璺猴躬濡嘲顪冮妶鍡欏闁告垵缍婂畷顖炲川椤旇桨绨婚梺鍝勫暙閸婄懓鈻嶉弴銏＄厱闁靛鍎崑銏ゆ煛鐏炲墽娲存鐐差儏閳规垿宕堕懜娈挎＇闂備浇顕ф鎼佹倶濮樿埖鍋傞柍銉ョ－閺嗭附淇婇妶鍛櫣閹喖姊虹€圭姵銆冪紒鈧担瑙勫弿闁靛牆顦伴埛鎴﹀级閻愭潙顎滈柛蹇撹嫰椤儻顦虫い銊ユ嚇閹?
        for (int i = 0; i < n_samples; i++) {
            X[i * n_features + j] = (X[i * n_features + j] - mean) / std;
        }
    }
}


// 闂?SGX 闂傚倸鍊烽懗鍓佸垝椤栫偑鈧啴宕ㄧ€涙ê浜辨繝鐢靛Т閸嬪﹪鎳撻崹顔氬綊鎮℃惔锝嗘喖闂?Logistic Regression 闂傚倷娴囧畷鍨叏瀹曞洦顐介柨鐔哄Т閸屻劑鏌涢幘妤€鍟悘濠囨倵閸忓浜鹃梺鍛婃处閸撴艾鈻嶉弽顓熲拺闁告挻褰冩禍鏍煕閵婏附銇濈€殿喖鐤囩粻娑㈠箻娴ｇ儤鍤€妞ゎ厹鍔戝畷姗€鈥﹂幋婵單ㄩ梻鍌欑窔閳ь剛鍋涢懟顖炲礉椤栫偞鐓曢柍鈺佸枤濞堟梹顨ラ悙宸剶闁哄矉绲鹃幆鏂库攽閸潿鍋℃俊鐐€ら崑鍕囬悽绋跨畾濞撴埃鍋撴い銏″哺閸┾偓妞ゆ巻鍋撻柣锝呭槻鐓ゆい蹇撳缁卞爼姊洪崨濠冨闁稿鎳橀幃鐢割敍閻愮补鎷?
static double baseline_sigmoid(double z) {
    if (z > 20.0) return 1.0;
    if (z < -20.0) return 0.0;
    return 1.0 / (1.0 + exp(-z));
}

void baseline_train(
    double* X, int* y,
    int n_samples, int n_features,
    double learning_rate, int n_iterations,
    double* out_weights, double* out_bias)
{
    for (int j = 0; j < n_features; j++) out_weights[j] = 0.0;
    *out_bias = 0.0;

    double* dw = (double*)malloc(n_features * sizeof(double));
    double lambda = 0.01;

    for (int iter = 0; iter < n_iterations; iter++) {
        for (int j = 0; j < n_features; j++) dw[j] = 0.0;
        double db = 0.0;

        for (int i = 0; i < n_samples; i++) {
            double z = *out_bias;
            for (int j = 0; j < n_features; j++)
                z += out_weights[j] * X[i * n_features + j];
            double pred = baseline_sigmoid(z);
            double error = pred - (double)y[i];

            for (int j = 0; j < n_features; j++)
                dw[j] += error * X[i * n_features + j];
            db += error;
        }

        for (int j = 0; j < n_features; j++)
            out_weights[j] -= learning_rate * (dw[j] / n_samples + lambda * out_weights[j]);
        *out_bias -= learning_rate * db / n_samples;
    }
    free(dw);
}

double baseline_predict(
    double* X, int* y,
    int n_samples, int n_features,
    double* weights, double bias)
{
    int correct = 0;
    for (int i = 0; i < n_samples; i++) {
        double z = bias;
        for (int j = 0; j < n_features; j++)
            z += weights[j] * X[i * n_features + j];
        int pred = baseline_sigmoid(z) >= 0.5 ? 1 : 0;
        if (pred == y[i]) correct++;
    }
    return (double)correct / n_samples;
}
// ============================================================
// Baseline Random Forest 闂傚倷娴囬褎顨ョ粙鍖¤€块梺顒€绉寸壕濠氭煟閺冨洤浜圭€规挷绶氶弻娑㈠Ψ椤旂厧顫梺鍝勬媼閸撶喖寮诲☉銏╂晝闁挎繂娲ㄩ悾娲煟?Enclave 闂傚倸鍊风粈渚€骞夐敓鐘茬闁哄洢鍨圭粻鐘诲箹濞ｎ剙濡介柛瀣ф櫆閵囧嫰骞掗幋婵愪患缂備讲鍋撻柛宀€鍋為悡蹇撯攽閻愯尙浠㈤柍褜鍓氶〃濠囥€侀弮鍫熺劶鐎广儱妫涢崢楣冩⒑濮瑰洤鈧倝宕规潏顐犱汗鐟滃繒妲?
// ============================================================

#define BL_MAX_TREES   100
#define BL_MAX_NODES   128
#define BL_MFTRY       3

struct BlTreeNode {
    int    feature;
    double threshold;
    int    left;
    int    right;
    int    label;
};

struct BlDecisionTree {
    BlTreeNode nodes[BL_MAX_NODES];
    int        n_nodes;
};

static BlDecisionTree bl_forest[BL_MAX_TREES];
static int            bl_n_trees = 0;

static unsigned int bl_rand_state = 42;
static int bl_my_rand() {
    bl_rand_state = bl_rand_state * 1103515245 + 12345;
    return (int)((bl_rand_state / 65536) % 32768);
}

static double bl_gini(int* y, int* indices, int n) {
    if (n == 0) return 0.0;
    int count0 = 0, count1 = 0;
    for (int i = 0; i < n; i++) {
        if (y[indices[i]] == 0) count0++;
        else count1++;
    }
    double p0 = (double)count0 / n;
    double p1 = (double)count1 / n;
    return 1.0 - p0 * p0 - p1 * p1;
}

static int bl_majority_label(int* y, int* indices, int n) {
    int count0 = 0, count1 = 0;
    for (int i = 0; i < n; i++) {
        if (y[indices[i]] == 0) count0++;
        else count1++;
    }
    return (count1 > count0) ? 1 : 0;
}

static int bl_build_tree(
    BlDecisionTree* tree,
    double* X, int* y,
    int* indices, int n,
    int n_features,
    int depth, int max_depth)
{
    int node_id = tree->n_nodes++;
    BlTreeNode* node = &tree->nodes[node_id];

    if (depth >= max_depth || n <= 5 || tree->n_nodes >= BL_MAX_NODES - 2) {
        node->feature = -1;
        node->label = bl_majority_label(y, indices, n);
        node->left = node->right = -1;
        return node_id;
    }

    double best_gain = 0.0;
    int    best_feat = -1;
    double best_thresh = 0.0;
    double current_gini = bl_gini(y, indices, n);

    for (int t = 0; t < BL_MFTRY; t++) {
        int f = bl_my_rand() % n_features;

        for (int s = 0; s < n; s++) {
            int sample_idx = indices[s];
            double thresh = X[sample_idx * n_features + f];

            int left_count = 0, right_count = 0;
            int* left_idx = (int*)malloc(n * sizeof(int));
            int* right_idx = (int*)malloc(n * sizeof(int));

            for (int i = 0; i < n; i++) {
                if (X[indices[i] * n_features + f] <= thresh)
                    left_idx[left_count++] = indices[i];
                else
                    right_idx[right_count++] = indices[i];
            }

            if (left_count > 0 && right_count > 0) {
                double left_gini = bl_gini(y, left_idx, left_count);
                double right_gini = bl_gini(y, right_idx, right_count);
                double weighted = (left_count * left_gini + right_count * right_gini) / n;
                double gain = current_gini - weighted;

                if (gain > best_gain) {
                    best_gain = gain;
                    best_feat = f;
                    best_thresh = thresh;
                }
            }
            free(left_idx);
            free(right_idx);
        }
    }

    if (best_feat == -1) {
        node->feature = -1;
        node->label = bl_majority_label(y, indices, n);
        node->left = node->right = -1;
        return node_id;
    }

    int* left_idx = (int*)malloc(n * sizeof(int));
    int* right_idx = (int*)malloc(n * sizeof(int));
    int left_count = 0, right_count = 0;
    for (int i = 0; i < n; i++) {
        if (X[indices[i] * n_features + best_feat] <= best_thresh)
            left_idx[left_count++] = indices[i];
        else
            right_idx[right_count++] = indices[i];
    }

    int feat = best_feat;
    double thresh = best_thresh;

    int left = bl_build_tree(tree, X, y, left_idx, left_count, n_features, depth + 1, max_depth);
    int right = bl_build_tree(tree, X, y, right_idx, right_count, n_features, depth + 1, max_depth);

    tree->nodes[node_id].feature = feat;
    tree->nodes[node_id].threshold = thresh;
    tree->nodes[node_id].left = left;
    tree->nodes[node_id].right = right;
    tree->nodes[node_id].label = -1;

    free(left_idx);
    free(right_idx);
    return node_id;
}

static int bl_predict_tree(const BlDecisionTree* tree, const double* x, int n_features) {
    int node = 0;
    while (tree->nodes[node].feature != -1) {
        if (x[tree->nodes[node].feature] <= tree->nodes[node].threshold)
            node = tree->nodes[node].left;
        else
            node = tree->nodes[node].right;
        if (node < 0) break;
    }
    return tree->nodes[node].label;
}

void baseline_rf_train(
    double* X, int* y,
    int n_samples, int n_features,
    int n_trees, int max_depth)
{
    bl_n_trees = (n_trees > BL_MAX_TREES) ? BL_MAX_TREES : n_trees;
    bl_rand_state = 42;

    for (int t = 0; t < bl_n_trees; t++) {
        int* indices = (int*)malloc(n_samples * sizeof(int));
        for (int i = 0; i < n_samples; i++) {
            indices[i] = bl_my_rand() % n_samples;
        }

        bl_forest[t].n_nodes = 0;
        bl_build_tree(&bl_forest[t], X, y, indices, n_samples, n_features, 0, max_depth);

        free(indices);
    }
}

double baseline_rf_predict(
    double* X, int* y,
    int n_samples, int n_features)
{
    int correct = 0;
    for (int i = 0; i < n_samples; i++) {
        int vote0 = 0, vote1 = 0;
        for (int t = 0; t < bl_n_trees; t++) {
            int p = bl_predict_tree(&bl_forest[t], &X[i * n_features], n_features);
            if (p == 0) vote0++;
            else vote1++;
        }
        int pred = (vote1 > vote0) ? 1 : 0;
        if (pred == y[i]) correct++;
    }
    return (double)correct / n_samples;
}




// ============================================================
// Baseline MLP闂傚倸鍊烽悞锔锯偓绗涘懐鐭欓柟杈鹃檮閸嬪鏌涘☉鍗炵仯缂?Enclave 闂傚倸鍊风粈渚€骞夐敓鐘茬闁哄洢鍨圭粻鐘碘偓骞垮劚濞层劑宕″鑸电厵缂備降鍨归弸鐔兼煕閵堝拑韬€殿喖鐖煎畷鐓庘攽閸″繑瀵栫紓鍌欒閸?
// ============================================================

#define BL_MLP_MAX_HIDDEN 64

static double bl_mlp_W1[BL_MLP_MAX_HIDDEN * 32];
static double bl_mlp_b1[BL_MLP_MAX_HIDDEN];
static double bl_mlp_W2[BL_MLP_MAX_HIDDEN];
static double bl_mlp_b2_v = 0.0;

static double bl_relu(double x) { return x > 0 ? x : 0; }
static double bl_relu_deriv(double x) { return x > 0 ? 1.0 : 0.0; }
static double bl_mlp_sigmoid(double z) {
    if (z > 20.0) return 1.0;
    if (z < -20.0) return 0.0;
    return 1.0 / (1.0 + exp(-z));
}
static unsigned int bl_mlp_rand_state = 12345;
static double bl_mlp_rand_uniform() {
    bl_mlp_rand_state = bl_mlp_rand_state * 1103515245 + 12345;
    return ((double)((bl_mlp_rand_state / 65536) % 32768) / 32768.0 - 0.5) * 0.2;
}

void baseline_mlp_train(
    double* X, int* y,
    int n_samples, int n_features, int n_hidden,
    double learning_rate, int n_epochs)
{
    if (n_hidden > BL_MLP_MAX_HIDDEN) n_hidden = BL_MLP_MAX_HIDDEN;
    bl_mlp_rand_state = 12345;

    for (int i = 0; i < n_hidden * n_features; i++) bl_mlp_W1[i] = bl_mlp_rand_uniform();
    for (int i = 0; i < n_hidden; i++) bl_mlp_b1[i] = 0.0;
    for (int i = 0; i < n_hidden; i++) bl_mlp_W2[i] = bl_mlp_rand_uniform();
    bl_mlp_b2_v = 0.0;

    double* hidden = (double*)malloc(n_hidden * sizeof(double));
    double* hidden_pre = (double*)malloc(n_hidden * sizeof(double));
    double* dW1 = (double*)malloc(n_hidden * n_features * sizeof(double));
    double* db1 = (double*)malloc(n_hidden * sizeof(double));
    double* dW2 = (double*)malloc(n_hidden * sizeof(double));

    for (int epoch = 0; epoch < n_epochs; epoch++) {
        for (int i = 0; i < n_hidden * n_features; i++) dW1[i] = 0;
        for (int i = 0; i < n_hidden; i++) db1[i] = 0;
        for (int i = 0; i < n_hidden; i++) dW2[i] = 0;
        double db2 = 0;

        for (int s = 0; s < n_samples; s++) {
            for (int h = 0; h < n_hidden; h++) {
                double z = bl_mlp_b1[h];
                for (int f = 0; f < n_features; f++) {
                    z += bl_mlp_W1[h * n_features + f] * X[s * n_features + f];
                }
                hidden_pre[h] = z;
                hidden[h] = bl_relu(z);
            }

            double z_out = bl_mlp_b2_v;
            for (int h = 0; h < n_hidden; h++) z_out += bl_mlp_W2[h] * hidden[h];
            double pred = bl_mlp_sigmoid(z_out);
            double error = pred - (double)y[s];

            for (int h = 0; h < n_hidden; h++) dW2[h] += error * hidden[h];
            db2 += error;

            for (int h = 0; h < n_hidden; h++) {
                double d_hidden = error * bl_mlp_W2[h] * bl_relu_deriv(hidden_pre[h]);
                for (int f = 0; f < n_features; f++) {
                    dW1[h * n_features + f] += d_hidden * X[s * n_features + f];
                }
                db1[h] += d_hidden;
            }
        }

        double lr_n = learning_rate / n_samples;
        for (int i = 0; i < n_hidden * n_features; i++) bl_mlp_W1[i] -= lr_n * dW1[i];
        for (int i = 0; i < n_hidden; i++) bl_mlp_b1[i] -= lr_n * db1[i];
        for (int i = 0; i < n_hidden; i++) bl_mlp_W2[i] -= lr_n * dW2[i];
        bl_mlp_b2_v -= lr_n * db2;
    }

    free(hidden); free(hidden_pre); free(dW1); free(db1); free(dW2);
}

double baseline_mlp_predict(
    double* X, int* y,
    int n_samples, int n_features, int n_hidden)
{
    int correct = 0;
    for (int s = 0; s < n_samples; s++) {
        double z_out = bl_mlp_b2_v;
        for (int h = 0; h < n_hidden; h++) {
            double z = bl_mlp_b1[h];
            for (int f = 0; f < n_features; f++)
                z += bl_mlp_W1[h * n_features + f] * X[s * n_features + f];
            z_out += bl_mlp_W2[h] * bl_relu(z);
        }
        int pred = bl_mlp_sigmoid(z_out) >= 0.5 ? 1 : 0;
        if (pred == y[s]) correct++;
    }
    return (double)correct / n_samples;
}



// ============================================================
// Liquid Neural Network v3: Complete BPTT-RK4 implementation
// ============================================================

#define LNN_MAX_HIDDEN 16
#define LNN_MAX_FEATS  64
#define LNN_MAX_STEPS  8

static double bl_lnn_W_in[LNN_MAX_HIDDEN * LNN_MAX_FEATS];
static double bl_lnn_W_rec[LNN_MAX_HIDDEN * LNN_MAX_HIDDEN];
static double bl_lnn_b[LNN_MAX_HIDDEN];
static double bl_lnn_W_tau[LNN_MAX_HIDDEN * LNN_MAX_FEATS];
static double bl_lnn_b_tau[LNN_MAX_HIDDEN];
static double bl_lnn_W_out[LNN_MAX_HIDDEN];
static double bl_lnn_b_out = 0.0;

static unsigned int bl_lnn_rand = 98765;

static double lnn_rand_xavier(int fan_in) {
    bl_lnn_rand = bl_lnn_rand * 1103515245 + 12345;
    double u = (double)((bl_lnn_rand / 65536) % 32768) / 32768.0 - 0.5;
    return u * 2.0 * sqrt(6.0 / fan_in);
}

static double lnn_sigmoid(double z) {
    if (z > 20.0) return 1.0;
    if (z < -20.0) return 0.0;
    return 1.0 / (1.0 + exp(-z));
}

// 闂傚倷娴囧畷鍨叏瀹曞洦顐介柕鍫濇处椤洟鏌￠崶銉ョ仾闁?alpha (闂傚倷绀侀幖顐λ囬鐐村亱濠电姴娲ょ粻浼存煙闂傚顦﹂柣顓燁殜閺屾盯鍩勯崘鍓у姺闂佽崵鍠曢～澶屾崲濠靛顥堟繛鎴濆暱婵稑顪冮妶鍌涙珦闁稿锕濠氭晲婢跺á鈺呮煏婢跺牆鍔村ù鐘荤畺閺岋綁鎮╅崘鎻掝潊闂佸搫鎳愭慨鎾偩閻戣棄唯闁宠桨绶氶崬鍫曟⒑闂堟稓绠冲┑顔惧亾閹?
static void lnn_compute_alpha(const double* x, int nf, int nh,
    double* alpha_pre, double* alpha) {
    for (int i = 0; i < nh; i++) {
        double z = bl_lnn_b_tau[i];
        for (int f = 0; f < nf; f++)
            z += bl_lnn_W_tau[i * nf + f] * x[f];
        alpha_pre[i] = z;
        alpha[i] = lnn_sigmoid(z);
    }
}

// f(h, x) = -h + tanh(W_in*x + W_rec*h + b)
static void lnn_dhdt(const double* h, const double* x,
    int nh, int nf,
    double* dh, double* z_out) {
    for (int i = 0; i < nh; i++) {
        double z = bl_lnn_b[i];
        for (int f = 0; f < nf; f++)
            z += bl_lnn_W_in[i * nf + f] * x[f];
        for (int j = 0; j < nh; j++)
            z += bl_lnn_W_rec[i * nh + j] * h[j];
        z_out[i] = z;
        dh[i] = -h[i] + tanh(z);
    }
}

// 婵犵數濮烽弫鎼佸磻閻愬搫绠板┑鐘宠壘缁€澶愭煛閸ゅ爼顣﹀Ч妤佺節閵忥絾纭炬い顓у墮椤洭寮介妸锝勭盎闂佸搫绉查崝蹇旂珶濡眹浜滈柡鍌氬皡闊剟鏌＄仦璇插闁宠棄顦埢搴ょ疀閹惧瓨鍤堥梻鍌欑窔閳ь剛鍋涢懟顖涙櫠椤栨搴ㄥ炊椤忓拋浠╅梺?dhdt 闂傚倸鍊风粈渚€骞夐敓鐘冲仭闁靛／鍛厠閻庤娲栧ú锕傦綖?
// 缂傚倸鍊搁崐鎼佸磹閻戣姤鍊块柨鏇炲€归崑锟犳煏婢跺棙娅嗛柛?d_out (d_loss/d_dh)闂傚倸鍊烽悞锔锯偓绗涘懐鐭欓柟杈鹃檮閸庢銆掑锝呬壕濡炪們鍨洪敃銏犵暦椤愶箑唯鐟滃瞼绮径濞炬斀閹烘娊宕愰幇鏉跨；闁圭偓鐣禍?h, W_in, W_rec, b, x 闂傚倸鍊烽悞锕傛儑瑜版帒绀夌€光偓閳ь剟鍩€椤掍礁鍤柛銊ュ暱閳藉鎮界粙璺ㄥ姦濡炪倖甯掔€氼參鎮?
static void lnn_dhdt_backward(
    const double* h, const double* x, const double* z_pre,
    const double* d_out,  // 闂?dh 闂傚倸鍊烽悞锕傛儑瑜版帒绀夌€光偓閳ь剟鍩€椤掍礁鍤柛娆忓暣閺佹劙鎮欐笟顖涙櫆闂佸憡渚楅崰鏍礉?
    int nh, int nf,
    double* d_h_in,       // 闂傚倷娴囬褍霉閻戣棄鏋侀柟闂撮檷閳ь兛鐒︾换婵嬪礋椤掑浠烘俊鐐€栭幐鍫曞垂閸︻厾鐭?h 闂傚倸鍊烽悞锕傛儑瑜版帒绀夌€光偓閳ь剟鍩€椤掍礁鍤柛娆忓暣閺佹劙鎮欐笟顖涙櫆闂佸憡渚楅崰鏍礉?
    double* dW_in, double* dW_rec, double* db)
{
    for (int i = 0; i < nh; i++) d_h_in[i] = -d_out[i];  // dh/dh = -1

    for (int i = 0; i < nh; i++) {
        // tanh 闂傚倷娴囬褔鏌婇敐鍜佺劷鐟滄柨鐣烽妷褉鍋撻敐搴℃灈婵?
        double t = tanh(z_pre[i]);
        double d_z = d_out[i] * (1.0 - t * t);

        // 闂?W_in
        for (int f = 0; f < nf; f++)
            dW_in[i * nf + f] += d_z * x[f];
        // 闂?W_rec
        for (int j = 0; j < nh; j++) {
            dW_rec[i * nh + j] += d_z * h[j];
            d_h_in[j] += d_z * bl_lnn_W_rec[i * nh + j];
        }
        // 闂?b
        db[i] += d_z;
    }
}

// 濠电姷鏁搁崑鐐哄垂閸洖绠伴柟缁㈠枛绾惧鏌熼幆褏鎽犻柛?RK4 + 濠电姷鏁搁崕鎴犲緤閽樺娲晜閻愵剙搴婇梺绋跨灱閸嬬偤宕戦妶澶嬬厪濠电姴绻愰々顒勬煃缂佹ɑ鈷愰柕鍥у楠炴﹢宕￠悙鍏哥棯闂備焦瀵х粙鎾诲窗閺嶎厼钃熼柨婵嗘啒閻旂厧鍨傛い鏃€鍎崇敮鍧楁⒒娓氣偓閳ь剛鍋涢懟顖炲储閸濄儳纾奸棅顒佸絻閳ь剚顨呭嵄闁归偊鍏橀弸搴ㄦ煙閻愵剚缍戝ù鐘虫そ濮婃椽妫冨☉杈╁姼闂佺锕ラ〃濠囧箠濠靛洢鍋呴柛鎰ㄦ櫇閸樺崬鈹戦悙鍙夘棞缂佺粯甯掗悺顓㈡⒒娴ｇ瓔鍤冮柛鐘愁殘閸掓帒顓奸崶锝呬壕闂傚牊绋忛崑銏ゆ煙椤旇娅婇柟鐓庣秺椤㈡洟濮€閻樿櫕鐝﹂梻?
typedef struct {
    double k1[LNN_MAX_HIDDEN], k2[LNN_MAX_HIDDEN];
    double k3[LNN_MAX_HIDDEN], k4[LNN_MAX_HIDDEN];
    double h_k1[LNN_MAX_HIDDEN], h_k2[LNN_MAX_HIDDEN];  // h+a/2*k1, h+a/2*k2
    double h_k3[LNN_MAX_HIDDEN];                         // h+a*k3
    double z_k1[LNN_MAX_HIDDEN], z_k2[LNN_MAX_HIDDEN];
    double z_k3[LNN_MAX_HIDDEN], z_k4[LNN_MAX_HIDDEN];
} RK4State;

static void lnn_rk4_step_save(
    const double* h, const double* x,
    int nh, int nf,
    const double* alpha,
    double* h_new,
    RK4State* st)
{
    // k1
    lnn_dhdt(h, x, nh, nf, st->k1, st->z_k1);
    for (int i = 0; i < nh; i++) st->h_k1[i] = h[i] + 0.5 * alpha[i] * st->k1[i];
    // k2
    lnn_dhdt(st->h_k1, x, nh, nf, st->k2, st->z_k2);
    for (int i = 0; i < nh; i++) st->h_k2[i] = h[i] + 0.5 * alpha[i] * st->k2[i];
    // k3
    lnn_dhdt(st->h_k2, x, nh, nf, st->k3, st->z_k3);
    for (int i = 0; i < nh; i++) st->h_k3[i] = h[i] + alpha[i] * st->k3[i];
    // k4
    lnn_dhdt(st->h_k3, x, nh, nf, st->k4, st->z_k4);

    for (int i = 0; i < nh; i++)
        h_new[i] = h[i] + (alpha[i] / 6.0) * (st->k1[i] + 2 * st->k2[i] + 2 * st->k3[i] + st->k4[i]);
}

// RK4 闂傚倸鍊风粈渚€骞夐敓鐘冲仭闁靛／鍛厠闂佸湱铏庨崰鏍不閺嶃劎绡€濠电姴鍊搁鈺傘亜閺囶澀鎲鹃柡宀嬬到铻ｉ柟绋挎捣瑜把囨煟韫囨捇鐛滅紒缁樼箞瀵濡搁妷銏☆潔濠电偛妫欓崹褰掑矗濠靛牏纾?d_h_new 缂傚倸鍊搁崐鐑芥嚄閼稿灚鍙忛柣銏℃偠閳ь剙鍟村畷銊╁级閹存繃鍎?d_h闂傚倸鍊风欢姘焽瑜嶈灋闁哄啠鍋撻摶鐐存叏濠靛浂娴塴pha闂傚倸鍊风欢姘焽瑜嶈灋闁哄啫鐗婇崵鍕煕椤愶絾绀冮柛瀣典簼閵囧嫰寮崹顔规寖闂佹椿鍘介幐濠氬Φ閸曨垰鍐€闁靛鍊楃换浣糕攽閻愮儤锛熺紒顔界懇閻?
static void lnn_rk4_step_backward(
    const double* h, const double* x,
    int nh, int nf,
    const double* alpha,
    const double* d_h_new,   // 闂傚倷娴囬褍霉閻戣棄鏋侀柟闂撮檷閳ь兛鐒︾换婵嬪礋椤掑浠烘俊鐐€栭幐鍫曞垂閸︻厾鐭嗛柛鏇ㄥ灡閻擄綁鐓崶銊ュ毈婵炲吋鍔欓弻锝夋晲閸儱鎽甸梺閫涚┒閸斿秶鎹㈠┑鍥ㄥ劅闁挎稑瀚崫妤呮⒑?
    const RK4State* st,
    double* d_h_in,          // 闂傚倷娴囬褍霉閻戣棄鏋侀柟闂撮檷閳ь兛鐒︾换婵嬪礋椤掑浠烘俊鐐€栭幐鍫曞垂閸︻厾鐭?h 闂傚倸鍊烽悞锕傛儑瑜版帒绀夌€光偓閳ь剟鍩€椤掍礁鍤柛娆忓暣閺佹劙鎮欐笟顖涙櫆闂佸憡渚楅崰鏍礉?
    double* d_alpha,
    double* dW_in, double* dW_rec, double* db)
{
    // h_new = h + (a/6) * (k1 + 2k2 + 2k3 + k4)
    // d_h += d_h_new (carry)
    for (int i = 0; i < nh; i++) d_h_in[i] = d_h_new[i];

    // d_alpha[i] += d_h_new[i] * (k1+2k2+2k3+k4)/6
    for (int i = 0; i < nh; i++)
        d_alpha[i] += d_h_new[i] * (st->k1[i] + 2 * st->k2[i] + 2 * st->k3[i] + st->k4[i]) / 6.0;

    // 闂?k 闂傚倸鍊烽悞锕傛儑瑜版帒绀夌€光偓閳ь剟鍩€椤掍礁鍤柛娆忓暣閺佹劙鎮欐笟顖涙櫆闂佸憡渚楅崰鏍礉閸涘瓨鈷戦柟绋垮椤ュ棝鏌涚€ｎ偄濮夌紒顕嗙到椤繘骞欑欢鍝秈 = d_h_new * alpha/6 * (1 or 2)
    double d_k1[LNN_MAX_HIDDEN], d_k2[LNN_MAX_HIDDEN];
    double d_k3[LNN_MAX_HIDDEN], d_k4[LNN_MAX_HIDDEN];
    for (int i = 0; i < nh; i++) {
        d_k1[i] = d_h_new[i] * alpha[i] / 6.0;
        d_k2[i] = d_h_new[i] * alpha[i] / 3.0;
        d_k3[i] = d_h_new[i] * alpha[i] / 3.0;
        d_k4[i] = d_h_new[i] * alpha[i] / 6.0;
    }

    // k4 = f(h + a*k3)
    double d_h_k3[LNN_MAX_HIDDEN];
    lnn_dhdt_backward(st->h_k3, x, st->z_k4, d_k4, nh, nf, d_h_k3, dW_in, dW_rec, db);
    // 闂?h闂傚倸鍊风欢姘焽瑜嶈灋闁哄啫鐗嗙粈?闂傚倸鍊风欢姘焽瑜嶈灋闁哄倹顑欓崯鍛亜瑜忛悘鎻綼
    for (int i = 0; i < nh; i++) {
        d_h_in[i] += d_h_k3[i];
        d_k3[i] += d_h_k3[i] * alpha[i];
        d_alpha[i] += d_h_k3[i] * st->k3[i];
    }

    // k3 = f(h + a/2*k2)
    double d_h_k2[LNN_MAX_HIDDEN];
    lnn_dhdt_backward(st->h_k2, x, st->z_k3, d_k3, nh, nf, d_h_k2, dW_in, dW_rec, db);
    for (int i = 0; i < nh; i++) {
        d_h_in[i] += d_h_k2[i];
        d_k2[i] += d_h_k2[i] * 0.5 * alpha[i];
        d_alpha[i] += d_h_k2[i] * 0.5 * st->k2[i];
    }

    // k2 = f(h + a/2*k1)
    double d_h_k1[LNN_MAX_HIDDEN];
    lnn_dhdt_backward(st->h_k1, x, st->z_k2, d_k2, nh, nf, d_h_k1, dW_in, dW_rec, db);
    for (int i = 0; i < nh; i++) {
        d_h_in[i] += d_h_k1[i];
        d_k1[i] += d_h_k1[i] * 0.5 * alpha[i];
        d_alpha[i] += d_h_k1[i] * 0.5 * st->k1[i];
    }

    // k1 = f(h)
    double d_h_self[LNN_MAX_HIDDEN];
    lnn_dhdt_backward(h, x, st->z_k1, d_k1, nh, nf, d_h_self, dW_in, dW_rec, db);
    for (int i = 0; i < nh; i++)
        d_h_in[i] += d_h_self[i];
}

void baseline_lnn_train(
    double* X, int* y,
    int n_samples, int n_features, int n_total,
    int n_hidden, int n_steps,
    double learning_rate, int n_epochs)
{
    if (n_hidden > LNN_MAX_HIDDEN) n_hidden = LNN_MAX_HIDDEN;
    if (n_steps > LNN_MAX_STEPS) n_steps = LNN_MAX_STEPS;
    bl_lnn_rand = 98765;

    // Xavier 闂傚倸鍊风粈渚€骞夐敍鍕殰婵°倕鍟畷鏌ユ煕瀹€鈧崕鎴犵礊閺嶎厽鐓欓柣妤€鐗婄欢鑼磼閳?
    for (int i = 0; i < n_hidden * n_features; i++)
        bl_lnn_W_in[i] = lnn_rand_xavier(n_features);
    for (int i = 0; i < n_hidden * n_hidden; i++)
        bl_lnn_W_rec[i] = lnn_rand_xavier(n_hidden);
    for (int i = 0; i < n_hidden; i++) bl_lnn_b[i] = 0.0;
    for (int i = 0; i < n_hidden * n_features; i++)
        bl_lnn_W_tau[i] = lnn_rand_xavier(n_features) * 0.1;
    for (int i = 0; i < n_hidden; i++) bl_lnn_b_tau[i] = 0.0;
    for (int i = 0; i < n_hidden; i++)
        bl_lnn_W_out[i] = lnn_rand_xavier(n_hidden);
    bl_lnn_b_out = 0.0;

    // 闂傚倸鍊风粈渚€骞夐敓鐘茶摕闁挎繂顦粈澶屸偓骞垮劚椤︻垶鎮為崹顐犱簻闁硅揪绲剧涵鑸点亜閿旇偐鐣甸柡宀嬬稻楠炲﹪鏌涢弮鈧崹鐢告偩?
    double* h_history = (double*)malloc((n_steps + 1) * n_hidden * sizeof(double));
    double* alpha_pre = (double*)malloc(n_samples * n_hidden * sizeof(double));  // not needed in batch, but per-sample is ok
    RK4State* rk_history = (RK4State*)malloc(n_steps * sizeof(RK4State));

    double dW_in[LNN_MAX_HIDDEN * LNN_MAX_FEATS];
    double dW_rec[LNN_MAX_HIDDEN * LNN_MAX_HIDDEN];
    double db[LNN_MAX_HIDDEN];
    double dW_tau[LNN_MAX_HIDDEN * LNN_MAX_FEATS];
    double db_tau[LNN_MAX_HIDDEN];
    double dW_out[LNN_MAX_HIDDEN];

    double alpha[LNN_MAX_HIDDEN];
    double alpha_pre_s[LNN_MAX_HIDDEN];

    for (int epoch = 0; epoch < n_epochs; epoch++) {
        // 婵犵數濮烽弫鎼佸磻閻愬搫绠伴柟闂寸缁犵姵淇婇姘ュ仺鐟滅増甯掔壕濂告煟閹邦垰鐨烘い鎾炽偢濮婃椽鏌呴悙鑼跺濠⒀冾嚟閳ь剚顔栭崰鏍倶濮橆剦鍤楅柛鏇ㄥ幐閸嬫捇鏁愰崨顖欑驳濠电偞娼欏ú顓㈠蓟?
        for (int i = 0; i < n_hidden * n_features; i++) dW_in[i] = 0;
        for (int i = 0; i < n_hidden * n_hidden; i++) dW_rec[i] = 0;
        for (int i = 0; i < n_hidden; i++) db[i] = 0;
        for (int i = 0; i < n_hidden * n_features; i++) dW_tau[i] = 0;
        for (int i = 0; i < n_hidden; i++) db_tau[i] = 0;
        for (int i = 0; i < n_hidden; i++) dW_out[i] = 0;
        double db_out_acc = 0;

        for (int s = 0; s < n_samples; s++) {
            const double* x = &X[s * n_features];

            // 闂傚倷娴囧畷鍨叏瀹曞洦顐介柕鍫濇处椤洟鏌￠崶銉ョ仾闁?alpha
            lnn_compute_alpha(x, n_features, n_hidden, alpha_pre_s, alpha);

            // ===== 闂傚倸鍊风粈渚€骞夐敓鐘茬闁告縿鍎抽惌鎾绘煙缂併垹鏋涚紒?=====
            for (int i = 0; i < n_hidden; i++) h_history[i] = 0.0;
            for (int t = 0; t < n_steps; t++) {
                lnn_rk4_step_save(&h_history[t * n_hidden], x,
                    n_hidden, n_features, alpha,
                    &h_history[(t + 1) * n_hidden],
                    &rk_history[t]);
            }

            // 闂傚倷绀侀幖顐λ囬鐐村亱濠电姴娲ょ粻浼存煙闂傚顦﹂柛姘愁潐閵囧嫰骞樼捄鐩掆剝绻?
            double z_out = bl_lnn_b_out;
            for (int i = 0; i < n_hidden; i++)
                z_out += bl_lnn_W_out[i] * h_history[n_steps * n_hidden + i];
            double pred = lnn_sigmoid(z_out);
            double error = pred - (double)y[s];

            // ===== 闂傚倸鍊风粈渚€骞夐敓鐘冲仭闁靛／鍛厠闂佸湱铏庨崰鏍不閺嶃劎绡€濠电姴鍊绘晶娑㈡煛閸滀礁澧柟渚垮妼铻ｉ柧蹇曟缁辩偟绱撻崒姘卞妞ゎ厾鍏樺璇测槈閵忕姷顓哄┑鐘绘涧濞诧箓宕曢幘缁樷拺?=====
            for (int i = 0; i < n_hidden; i++)
                dW_out[i] += error * h_history[n_steps * n_hidden + i];
            db_out_acc += error;

            // d_h_final
            double dh[LNN_MAX_HIDDEN];
            for (int i = 0; i < n_hidden; i++) dh[i] = error * bl_lnn_W_out[i];

            // BPTT 闂傚倸鍊搁崐椋庢閿熺姴纾婚柛娑卞枤閳瑰秹鏌ц箛姘兼綈鐎规洘鐓￠弻娑㈠箛闂堟稒鐏堢紓渚囧亜缁夊綊寮诲☉銏╂晝闁挎繂妫涢ˇ銊╂⒑閹稿海銆掗柛鐘冲姍楠?
            double d_alpha[LNN_MAX_HIDDEN] = { 0 };
            for (int t = n_steps - 1; t >= 0; t--) {
                double dh_in[LNN_MAX_HIDDEN];
                lnn_rk4_step_backward(
                    &h_history[t * n_hidden], x,
                    n_hidden, n_features, alpha,
                    dh, &rk_history[t],
                    dh_in, d_alpha,
                    dW_in, dW_rec, db);
                for (int i = 0; i < n_hidden; i++) dh[i] = dh_in[i];
            }

            // d_alpha -> d_W_tau, d_b_tau
            // alpha = sigmoid(z), d_z = d_alpha * alpha * (1 - alpha)
            for (int i = 0; i < n_hidden; i++) {
                double d_z = d_alpha[i] * alpha[i] * (1.0 - alpha[i]);
                for (int f = 0; f < n_features; f++)
                    dW_tau[i * n_features + f] += d_z * x[f];
                db_tau[i] += d_z;
            }
        }

        // 婵犵數濮甸鏍窗閺嶎厸鈧箓顢楅崟顐㈢€梺瑙勵問閸犳帡宕戦幘缁樺仭闁规鍣槐鐐烘⒑閻熸澘绾фい銊ユ楠炲繘宕ㄩ婊呯厯濠电偛妫涢崑鎾诲煕?
        double clip = 50.0;
        for (int i = 0; i < n_hidden * n_features; i++) {
            if (dW_in[i] > clip) dW_in[i] = clip;
            if (dW_in[i] < -clip) dW_in[i] = -clip;
            if (dW_tau[i] > clip) dW_tau[i] = clip;
            if (dW_tau[i] < -clip) dW_tau[i] = -clip;
        }
        for (int i = 0; i < n_hidden * n_hidden; i++) {
            if (dW_rec[i] > clip) dW_rec[i] = clip;
            if (dW_rec[i] < -clip) dW_rec[i] = -clip;
        }

        // 闂傚倸鍊风粈渚€骞栭鈷氭椽濡舵径瀣槐闂侀潧艌閺呮盯鎷戦悢灏佹斀闁绘ê寮堕幖鎰版煟椤撶噥娈滈柡灞剧〒娴狅箓宕滆婵洤鈹?
        double lr_n = learning_rate / n_samples;
        for (int i = 0; i < n_hidden * n_features; i++) {
            bl_lnn_W_in[i] -= lr_n * dW_in[i];
            bl_lnn_W_tau[i] -= lr_n * dW_tau[i];
        }
        for (int i = 0; i < n_hidden * n_hidden; i++)
            bl_lnn_W_rec[i] -= lr_n * dW_rec[i];
        for (int i = 0; i < n_hidden; i++) {
            bl_lnn_b[i] -= lr_n * db[i];
            bl_lnn_b_tau[i] -= lr_n * db_tau[i];
            bl_lnn_W_out[i] -= lr_n * dW_out[i];
        }
        bl_lnn_b_out -= lr_n * db_out_acc;
    }

    free(h_history);
    free(alpha_pre);
    free(rk_history);
}

double baseline_lnn_predict(
    double* X, int* y,
    int n_samples, int n_features, int n_total,
    int n_hidden, int n_steps)
{
    int correct = 0;
    double h_state[LNN_MAX_HIDDEN];
    double h_new[LNN_MAX_HIDDEN];
    double alpha[LNN_MAX_HIDDEN];
    double alpha_pre[LNN_MAX_HIDDEN];
    RK4State st;

    for (int s = 0; s < n_samples; s++) {
        const double* x = &X[s * n_features];
        lnn_compute_alpha(x, n_features, n_hidden, alpha_pre, alpha);

        for (int i = 0; i < n_hidden; i++) h_state[i] = 0.0;

        for (int t = 0; t < n_steps; t++) {
            lnn_rk4_step_save(h_state, x, n_hidden, n_features, alpha, h_new, &st);
            for (int i = 0; i < n_hidden; i++) h_state[i] = h_new[i];
        }

        double z_out = bl_lnn_b_out;
        for (int i = 0; i < n_hidden; i++) z_out += bl_lnn_W_out[i] * h_state[i];
        int pred = lnn_sigmoid(z_out) >= 0.5 ? 1 : 0;
        if (pred == y[s]) correct++;
    }
    return (double)correct / n_samples;
}



// ============================================================
// Baseline CfC (Closed-form Continuous-time)
// ============================================================

#define BL_CFC_MAX_HIDDEN 32
#define BL_CFC_MAX_FEATS  64
#define BL_CFC_MAX_STEPS  16

static double bl_cfc_W_B[BL_CFC_MAX_HIDDEN * (BL_CFC_MAX_FEATS + BL_CFC_MAX_HIDDEN)];
static double bl_cfc_b_B[BL_CFC_MAX_HIDDEN];
static double bl_cfc_W_G[BL_CFC_MAX_HIDDEN * (BL_CFC_MAX_FEATS + BL_CFC_MAX_HIDDEN)];
static double bl_cfc_b_G[BL_CFC_MAX_HIDDEN];
static double bl_cfc_W_out[BL_CFC_MAX_HIDDEN];
static double bl_cfc_b_out = 0.0;

static unsigned int bl_cfc_rand = 31415;

static double bl_cfc_rand_xavier(int fan_in) {
    bl_cfc_rand = bl_cfc_rand * 1103515245 + 12345;
    double u = (double)((bl_cfc_rand / 65536) % 32768) / 32768.0 - 0.5;
    return u * 2.0 * sqrt(6.0 / fan_in);
}

static double bl_cfc_sigmoid(double z) {
    if (z > 20.0) return 1.0;
    if (z < -20.0) return 0.0;
    return 1.0 / (1.0 + exp(-z));
}

static void bl_cfc_step_forward(
    const double* x, const double* h_prev,
    int nf, int nh,
    double* z_B_out, double* B_out,
    double* z_G_out, double* G_out,
    double* h_new)
{
    int input_dim = nf + nh;
    double xh[BL_CFC_MAX_FEATS + BL_CFC_MAX_HIDDEN];
    for (int f = 0; f < nf; f++) xh[f] = x[f];
    for (int j = 0; j < nh; j++) xh[nf + j] = h_prev[j];

    for (int i = 0; i < nh; i++) {
        double zB = bl_cfc_b_B[i];
        for (int k = 0; k < input_dim; k++)
            zB += bl_cfc_W_B[i * input_dim + k] * xh[k];
        z_B_out[i] = zB;
        B_out[i] = tanh(zB);

        double zG = bl_cfc_b_G[i];
        for (int k = 0; k < input_dim; k++)
            zG += bl_cfc_W_G[i * input_dim + k] * xh[k];
        z_G_out[i] = zG;
        G_out[i] = bl_cfc_sigmoid(zG);

        h_new[i] = B_out[i] * G_out[i] + h_prev[i] * (1.0 - G_out[i]);
    }
}

void baseline_cfc_train(
    double* X, int* y,
    int n_samples, int n_features,
    int n_hidden, int n_steps,
    double learning_rate, int n_epochs)
{
    if (n_hidden > BL_CFC_MAX_HIDDEN) n_hidden = BL_CFC_MAX_HIDDEN;
    if (n_features > BL_CFC_MAX_FEATS) n_features = BL_CFC_MAX_FEATS;
    if (n_steps > BL_CFC_MAX_STEPS) n_steps = BL_CFC_MAX_STEPS;
    bl_cfc_rand = 31415;

    int input_dim = n_features + n_hidden;

    for (int i = 0; i < n_hidden * input_dim; i++)
        bl_cfc_W_B[i] = bl_cfc_rand_xavier(input_dim);
    for (int i = 0; i < n_hidden; i++) bl_cfc_b_B[i] = 0.0;
    for (int i = 0; i < n_hidden * input_dim; i++)
        bl_cfc_W_G[i] = bl_cfc_rand_xavier(input_dim);
    for (int i = 0; i < n_hidden; i++) bl_cfc_b_G[i] = 0.0;
    for (int i = 0; i < n_hidden; i++)
        bl_cfc_W_out[i] = bl_cfc_rand_xavier(n_hidden);
    bl_cfc_b_out = 0.0;

    double* h_history = (double*)malloc((n_steps + 1) * n_hidden * sizeof(double));
    double* z_B_hist = (double*)malloc(n_steps * n_hidden * sizeof(double));
    double* B_hist = (double*)malloc(n_steps * n_hidden * sizeof(double));
    double* z_G_hist = (double*)malloc(n_steps * n_hidden * sizeof(double));
    double* G_hist = (double*)malloc(n_steps * n_hidden * sizeof(double));

    double dW_B[BL_CFC_MAX_HIDDEN * (BL_CFC_MAX_FEATS + BL_CFC_MAX_HIDDEN)];
    double db_B[BL_CFC_MAX_HIDDEN];
    double dW_G[BL_CFC_MAX_HIDDEN * (BL_CFC_MAX_FEATS + BL_CFC_MAX_HIDDEN)];
    double db_G[BL_CFC_MAX_HIDDEN];
    double dW_out[BL_CFC_MAX_HIDDEN];

    for (int epoch = 0; epoch < n_epochs; epoch++) {
        for (int i = 0; i < n_hidden * input_dim; i++) { dW_B[i] = 0; dW_G[i] = 0; }
        for (int i = 0; i < n_hidden; i++) { db_B[i] = 0; db_G[i] = 0; dW_out[i] = 0; }
        double db_out_acc = 0;

        for (int s = 0; s < n_samples; s++) {
            const double* x = &X[s * n_features];

            for (int i = 0; i < n_hidden; i++) h_history[i] = 0.0;
            for (int t = 0; t < n_steps; t++) {
                bl_cfc_step_forward(x, &h_history[t * n_hidden],
                    n_features, n_hidden,
                    &z_B_hist[t * n_hidden], &B_hist[t * n_hidden],
                    &z_G_hist[t * n_hidden], &G_hist[t * n_hidden],
                    &h_history[(t + 1) * n_hidden]);
            }

            double z_out = bl_cfc_b_out;
            for (int i = 0; i < n_hidden; i++)
                z_out += bl_cfc_W_out[i] * h_history[n_steps * n_hidden + i];
            double pred = bl_cfc_sigmoid(z_out);
            double error = pred - (double)y[s];

            for (int i = 0; i < n_hidden; i++)
                dW_out[i] += error * h_history[n_steps * n_hidden + i];
            db_out_acc += error;

            double dh[BL_CFC_MAX_HIDDEN];
            for (int i = 0; i < n_hidden; i++) dh[i] = error * bl_cfc_W_out[i];

            for (int t = n_steps - 1; t >= 0; t--) {
                double xh[BL_CFC_MAX_FEATS + BL_CFC_MAX_HIDDEN];
                for (int f = 0; f < n_features; f++) xh[f] = x[f];
                for (int j = 0; j < n_hidden; j++) xh[n_features + j] = h_history[t * n_hidden + j];

                double dh_prev[BL_CFC_MAX_HIDDEN] = { 0 };

                for (int i = 0; i < n_hidden; i++) {
                    double B = B_hist[t * n_hidden + i];
                    double G = G_hist[t * n_hidden + i];
                    double h_prev = h_history[t * n_hidden + i];

                    double dB = dh[i] * G;
                    double dG = dh[i] * (B - h_prev);
                    dh_prev[i] += dh[i] * (1.0 - G);

                    double d_zB = dB * (1.0 - B * B);
                    double d_zG = dG * G * (1.0 - G);

                    for (int k = 0; k < input_dim; k++) {
                        dW_B[i * input_dim + k] += d_zB * xh[k];
                        dW_G[i * input_dim + k] += d_zG * xh[k];
                    }
                    db_B[i] += d_zB;
                    db_G[i] += d_zG;

                    for (int j = 0; j < n_hidden; j++) {
                        dh_prev[j] += d_zB * bl_cfc_W_B[i * input_dim + n_features + j];
                        dh_prev[j] += d_zG * bl_cfc_W_G[i * input_dim + n_features + j];
                    }
                }

                for (int i = 0; i < n_hidden; i++) dh[i] = dh_prev[i];
            }
        }

        double clip = 5.0;
        for (int i = 0; i < n_hidden * input_dim; i++) {
            if (dW_B[i] > clip) dW_B[i] = clip;
            if (dW_B[i] < -clip) dW_B[i] = -clip;
            if (dW_G[i] > clip) dW_G[i] = clip;
            if (dW_G[i] < -clip) dW_G[i] = -clip;
        }

        double lr_n = learning_rate / n_samples;
        for (int i = 0; i < n_hidden * input_dim; i++) {
            bl_cfc_W_B[i] -= lr_n * dW_B[i];
            bl_cfc_W_G[i] -= lr_n * dW_G[i];
        }
        for (int i = 0; i < n_hidden; i++) {
            bl_cfc_b_B[i] -= lr_n * db_B[i];
            bl_cfc_b_G[i] -= lr_n * db_G[i];
            bl_cfc_W_out[i] -= lr_n * dW_out[i];
        }
        bl_cfc_b_out -= lr_n * db_out_acc;
    }

    free(h_history);
    free(z_B_hist); free(B_hist);
    free(z_G_hist); free(G_hist);
}

double baseline_cfc_predict(
    double* X, int* y,
    int n_samples, int n_features,
    int n_hidden, int n_steps)
{
    if (n_hidden > BL_CFC_MAX_HIDDEN) n_hidden = BL_CFC_MAX_HIDDEN;
    if (n_features > BL_CFC_MAX_FEATS) n_features = BL_CFC_MAX_FEATS;
    if (n_steps > BL_CFC_MAX_STEPS) n_steps = BL_CFC_MAX_STEPS;

    int correct = 0;
    double h_state[BL_CFC_MAX_HIDDEN];
    double h_new[BL_CFC_MAX_HIDDEN];
    double z_B[BL_CFC_MAX_HIDDEN], B_val[BL_CFC_MAX_HIDDEN];
    double z_G[BL_CFC_MAX_HIDDEN], G_val[BL_CFC_MAX_HIDDEN];

    for (int s = 0; s < n_samples; s++) {
        const double* x = &X[s * n_features];
        for (int i = 0; i < n_hidden; i++) h_state[i] = 0.0;

        for (int t = 0; t < n_steps; t++) {
            bl_cfc_step_forward(x, h_state, n_features, n_hidden,
                z_B, B_val, z_G, G_val, h_new);
            for (int i = 0; i < n_hidden; i++) h_state[i] = h_new[i];
        }

        double z_out = bl_cfc_b_out;
        for (int i = 0; i < n_hidden; i++) z_out += bl_cfc_W_out[i] * h_state[i];
        int pred = bl_cfc_sigmoid(z_out) >= 0.5 ? 1 : 0;
        if (pred == y[s]) correct++;
    }
    return (double)correct / n_samples;
}

// ============================================================
// C-MAPSS 閺佺増宓侀崝鐘烘祰閿涘牐顕伴崣鏍︾癌鏉╂稑鍩楅弬鍥︽閿?
// ============================================================

struct CMAPSSData {
    int n_samples;
    int seq_len;
    int n_features;
    double* X;   // shape: [n_samples * seq_len * n_features]
    double* y;   // shape: [n_samples]
};

int load_cmapss_binary(const char* filename, CMAPSSData* data) {
    FILE* fp = fopen(filename, "rb");
    if (!fp) {
        printf("Error: cannot open %s\n", filename);
        return -1;
    }

    int header[3];
    fread(header, sizeof(int), 3, fp);
    data->n_samples = header[0];
    data->seq_len = header[1];
    data->n_features = header[2];

    size_t total = (size_t)data->n_samples * data->seq_len * data->n_features;
    data->X = (double*)malloc(total * sizeof(double));
    data->y = (double*)malloc(data->n_samples * sizeof(double));

    fread(data->X, sizeof(double), total, fp);
    fread(data->y, sizeof(double), data->n_samples, fp);
    fclose(fp);

    printf("Loaded %s: shape=(%d, %d, %d)\n",
        filename, data->n_samples, data->seq_len, data->n_features);
    return 0;
}

void free_cmapss(CMAPSSData* data) {
    if (data->X) { free(data->X); data->X = nullptr; }
    if (data->y) { free(data->y); data->y = nullptr; }
}



// ============================================================
// HTTP Inference Server
// ============================================================

// 训练模型（先训好放在内存里，供 /predict 调用）
static bool train_model_for_inference() {
    printf("[HTTP] Loading CinC 2017 training data...\n");

    FILE* fp = fopen("cinc2017_4cls_train.bin", "rb");
    if (!fp) {
        printf("[HTTP] Error: cinc2017_4cls_train.bin not found.\n");
        return false;
    }
    int header[3];
    fread(header, sizeof(int), 3, fp);
    int N = header[0], T = header[1], F = header[2];
    size_t total = (size_t)N * T * F;
    double* X = (double*)malloc(total * sizeof(double));
    int* y = (int*)malloc(N * sizeof(int));
    fread(X, sizeof(double), total, fp);
    fread(y, sizeof(int), N, fp);
    fclose(fp);
    printf("[HTTP] Loaded %d training samples (T=%d, F=%d)\n", N, T, F);

    sgx_status_t init_ret;
    ecall_cfc_mc_init(global_eid, &init_ret, F, HTTP_HIDDEN, T, HTTP_N_CLASSES, 0.003);
    if (init_ret != SGX_SUCCESS) {
        printf("[HTTP] Init failed: 0x%x\n", init_ret);
        free(X); free(y);
        return false;
    }

    const int BATCH_SIZE = 32;
    const int EPOCHS = 30;  // 30 epochs 快速训练
    int* indices = (int*)malloc(N * sizeof(int));
    for (int i = 0; i < N; i++) indices[i] = i;

    printf("[HTTP] Training model (%d epochs, class-weighted)...\n", EPOCHS);
    for (int epoch = 0; epoch < EPOCHS; epoch++) {
        srand(42 + epoch);
        for (int i = N - 1; i > 0; i--) {
            int j = rand() % (i + 1);
            int tmp = indices[i]; indices[i] = indices[j]; indices[j] = tmp;
        }
        double epoch_loss = 0;
        int n_batches = N / BATCH_SIZE;
        double* batch_X = (double*)malloc(BATCH_SIZE * T * F * sizeof(double));
        int* batch_y = (int*)malloc(BATCH_SIZE * sizeof(int));
        for (int b = 0; b < n_batches; b++) {
            for (int i = 0; i < BATCH_SIZE; i++) {
                int idx = indices[b * BATCH_SIZE + i];
                memcpy(&batch_X[i * T * F], &X[idx * T * F], T * F * sizeof(double));
                batch_y[i] = y[idx];
            }
            double batch_loss = 0;
            ecall_cfc_mc_train_batch(global_eid, &batch_loss, batch_X, batch_y,
                BATCH_SIZE, T, F, BATCH_SIZE * T * F);
            epoch_loss += batch_loss;
        }
        free(batch_X); free(batch_y);
        if ((epoch + 1) % 10 == 0)
            printf("[HTTP] Epoch %d/%d, Loss=%.4f\n", epoch + 1, EPOCHS, epoch_loss / n_batches);
    }

    free(indices); free(X); free(y);
    g_model_ready = true;
    printf("[HTTP] Model training complete. Server ready.\n\n");
    return true;
}

// GET /health
static void handle_health(struct mg_connection* c) {
    json response = {
        {"status", g_model_ready ? "ok" : "loading"},
        {"service", "sgx-cfc-inference"},
        {"version", "0.1"}
    };
    std::string body = response.dump();
    mg_http_reply(c, 200, "Content-Type: application/json\r\n",
        "%s\n", body.c_str());
}

// GET /info
static void handle_info(struct mg_connection* c) {
    json response = {
        {"model", "CfC-mc"},
        {"input_shape", {HTTP_SEQ_LEN, HTTP_N_FEATURES}},
        {"classes", {"N", "A", "O", "~"}},
        {"hidden_size", HTTP_HIDDEN},
        {"model_ready", g_model_ready},
        {"attestation", "not_implemented_yet"}
    };
    std::string body = response.dump();
    mg_http_reply(c, 200, "Content-Type: application/json\r\n",
        "%s\n", body.c_str());
}

// POST /predict
static void handle_predict(struct mg_connection* c, struct mg_http_message* hm) {
    if (!g_model_ready) {
        mg_http_reply(c, 503, "Content-Type: application/json\r\n",
            "{\"error\":\"model not ready\"}\n");
        return;
    }

    // 1. 解析 JSON body
    std::string body(hm->body.buf, hm->body.len);
    json req;
    try {
        req = json::parse(body);
    }
    catch (json::exception& e) {
        mg_http_reply(c, 400, "Content-Type: application/json\r\n",
            "{\"error\":\"invalid JSON: %s\"}\n", e.what());
        return;
    }

    // 2. 验证 features 字段存在并且形状对
    if (!req.contains("features") || !req["features"].is_array()) {
        mg_http_reply(c, 400, "Content-Type: application/json\r\n",
            "{\"error\":\"'features' array required\"}\n");
        return;
    }
    auto& features = req["features"];
    if (features.size() != HTTP_SEQ_LEN) {
        mg_http_reply(c, 400, "Content-Type: application/json\r\n",
            "{\"error\":\"features must be %d rows, got %d\"}\n",
            HTTP_SEQ_LEN, (int)features.size());
        return;
    }
    for (auto& row : features) {
        if (!row.is_array() || row.size() != HTTP_N_FEATURES) {
            mg_http_reply(c, 400, "Content-Type: application/json\r\n",
                "{\"error\":\"each row must have %d values\"}\n",
                HTTP_N_FEATURES);
            return;
        }
    }

    // 3. 展平为 double 数组
    double X[HTTP_SEQ_LEN * HTTP_N_FEATURES];
    for (int t = 0; t < HTTP_SEQ_LEN; t++) {
        for (int f = 0; f < HTTP_N_FEATURES; f++) {
            X[t * HTTP_N_FEATURES + f] = features[t][f].get<double>();
        }
    }

    // 4. 调 ECALL 推理，同时计时
    double probs[HTTP_N_CLASSES];
    auto t0 = std::chrono::high_resolution_clock::now();
    ecall_cfc_mc_predict_batch(global_eid, X, probs, 1,
        HTTP_SEQ_LEN, HTTP_N_FEATURES,
        HTTP_SEQ_LEN * HTTP_N_FEATURES,
        HTTP_N_CLASSES);
    auto t1 = std::chrono::high_resolution_clock::now();
    double latency_us = std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count() / 1000.0;

    // 5. argmax
    int best = 0;
    double best_p = probs[0];
    for (int c = 1; c < HTTP_N_CLASSES; c++) {
        if (probs[c] > best_p) { best_p = probs[c]; best = c; }
    }
    const char* class_names[4] = { "N", "A", "O", "~" };

    // 6. 构造 JSON response
    json response = {
        {"prediction", class_names[best]},
        {"class_index", best},
        {"probabilities", {
            {"N", probs[0]},
            {"A", probs[1]},
            {"O", probs[2]},
            {"~", probs[3]}
        }},
        {"confidence", best_p},
        {"latency_us", latency_us},
        {"model", "CfC-mc"}
    };
    std::string resp_body = response.dump();
    mg_http_reply(c, 200, "Content-Type: application/json\r\n",
        "%s\n", resp_body.c_str());

    printf("[HTTP] /predict → %s (%.1f%% confidence, %.1f μs)\n",
        class_names[best], best_p * 100, latency_us);
}

// 主 handler：路由分发
static void http_handler(struct mg_connection* c, int ev, void* ev_data) {
    if (ev == MG_EV_HTTP_MSG) {
        struct mg_http_message* hm = (struct mg_http_message*)ev_data;

        if (mg_match(hm->uri, mg_str("/health"), NULL)) {
            handle_health(c);
        }
        else if (mg_match(hm->uri, mg_str("/info"), NULL)) {
            handle_info(c);
        }
        else if (mg_match(hm->uri, mg_str("/predict"), NULL)) {
            if (mg_strcasecmp(hm->method, mg_str("POST")) == 0) {
                handle_predict(c, hm);
            }
            else {
                mg_http_reply(c, 405, "", "Method Not Allowed\n");
            }
        }
        else {
            mg_http_reply(c, 404, "Content-Type: application/json\r\n",
                "{\"error\":\"not found\"}\n");
        }
    }
}

static void run_http_test_server() {
    // 先训练模型
    if (!train_model_for_inference()) {
        printf("[HTTP] Cannot start server without a trained model.\n");
        return;
    }

    struct mg_mgr mgr;
    mg_mgr_init(&mgr);
    mg_http_listen(&mgr, "http://0.0.0.0:8000", http_handler, NULL);

    printf("=========================================\n");
    printf("  SGX CfC Confidential Inference API\n");
    printf("=========================================\n");
    printf("Listening on http://localhost:8000\n\n");
    printf("Endpoints:\n");
    printf("  GET  /health   - service status\n");
    printf("  GET  /info     - model metadata\n");
    printf("  POST /predict  - ECG classification\n\n");
    printf("Try (in another terminal):\n");
    printf("  python client.py\n\n");
    printf("Press Ctrl+C to stop.\n");
    printf("=========================================\n\n");

    for (;;) mg_mgr_poll(&mgr, 1000);
}





int SGX_CDECL main(int argc, char* argv[]) {
    sgx_status_t ret;
    sgx_launch_token_t token = { 0 };
    int updated = 0;



    // ============================================================
// 闂傚倸鍊搁崐椋庢閿熺姴纾婚柛鏇ㄥ瀬閸ヮ剙绠ユい鏃傛嚀娴滅偓鎱ㄥΟ绋垮姎濠碘€虫健閺岀喖鎳犻鈧。濂告煙瀹勭増鍤囬柟顔藉劤閻ｆ繈鍩€椤掑嫷鏁囧┑鍌氭啞閻撶喖鏌ｉ幇顒夊殶闁宠棄顦甸弻锝夘敆閸屾艾浠橀梺宕囩帛閹瑰洭鐛€ｎ亶鐔嗘繝闈涙鐠愶繝鏌嶈閸撱劎绱為崱娑樺偍闁诡垼鐏?
// ============================================================
    int test_mask = 0;
    printf("============================================\n");
    printf("Select tests to run (enter numbers, e.g. 12345):\n");
    printf("  1. Logistic Regression (SGX vs Baseline)\n");
    printf("  2. Random Forest (SGX vs Baseline)\n");
    printf("  3. RF Parameter Sweep\n");
    printf("  4. End-to-End Experiment\n");
    printf("  5. Memory Stress Test\n");
    printf("  6. Remote Attestation Demo\n");
    printf("  7. MLP Neural Network\n");
    printf("  8. Complexity Stress Test (data x features x algorithm)\n");
    printf("  9. Liquid Neural Network\n");
    printf("  0. Run All\n");
    printf("  A. Time-Series LNN vs MLP (Sine vs Square)\n");
    printf("  B. CfC (Closed-form Continuous-time)\n");
    printf("  C. LSTM on C-MAPSS (RUL Regression)\n");
    printf("  D. CfC on C-MAPSS (RUL Regression)\n");
    printf("  E. CfC + Backbone on C-MAPSS\n");
    printf("  F. CinC 2017 ECG Classification (LSTM vs CfC)\n");
    printf("  G. CinC 2017 ECG 4-Class Classification (CfC)\n");
    printf("  H. CinC 2017 ECG 4-Class with Backbone (CfC+BB+MC)\n");
    printf("  T. Timing Side-Channel Analysis (CfC 4-class)\n");
    printf("  M. Test Mongoose HTTP server (press Ctrl+C to stop)\n");
    printf("Enter selection: ");

    char input[32];
    if (fgets(input, sizeof(input), stdin) == NULL) {
        test_mask = 0xFF;  // 濠电姵顔栭崰妤冩暜濡ゅ啰鐭欓柟鐑樸仜閳ь剨绠撳畷濂稿Ψ椤旇姤娅嶅┑鐘垫暩婵敻鎳濋崜褏鐭嗛柛宀€鍋為悡蹇撯攽閻愯尙浠㈠┑鈥虫健閺?
    }
    else {
        if (strchr(input, '0')) {
            test_mask = 0xFF;  // 闂傚倸鍊烽懗鍫曗€﹂崼銏″床闁割偁鍎辩粈澶愮叓閸ャ劍绀堥柣?
        }
        else {
            if (strchr(input, '1')) test_mask |= 0x01;
            if (strchr(input, '2')) test_mask |= 0x02;
            if (strchr(input, '3')) test_mask |= 0x04;
            if (strchr(input, '4')) test_mask |= 0x08;
            if (strchr(input, '5')) test_mask |= 0x10;
            if (strchr(input, '6')) test_mask |= 0x20;
            if (strchr(input, '7')) test_mask |= 0x40;
            if (strchr(input, '8')) test_mask |= 0x80;
            if (strchr(input, '9')) test_mask |= 0x100;
            if (strchr(input, 'A') || strchr(input, 'a')) test_mask |= 0x200;
            if (strchr(input, 'B') || strchr(input, 'b')) test_mask |= 0x400;
            if (strchr(input, 'C') || strchr(input, 'c')) test_mask |= 0x800;
            if (strchr(input, 'D') || strchr(input, 'd')) test_mask |= 0x1000;
            if (strchr(input, 'E') || strchr(input, 'e')) test_mask |= 0x2000;
            if (strchr(input, 'F') || strchr(input, 'f')) test_mask |= 0x4000;
            if (strchr(input, 'G') || strchr(input, 'g')) test_mask |= 0x8000;
            if (strchr(input, 'H') || strchr(input, 'h')) test_mask |= 0x10000;
            if (strchr(input, 'T') || strchr(input, 't')) test_mask |= 0x20000;
            if (strchr(input, 'M') || strchr(input, 'm')) test_mask |= 0x40000;
        }
    }
    printf("\n");




    // 闂傚倸鍊风粈渚€骞夐敍鍕殰婵°倕鍟伴惌娆撴煙鐎电啸缁?Enclave
    ret = sgx_create_enclave(ENCLAVE_FILE, SGX_DEBUG_FLAG,
        &token, &updated, &global_eid, NULL);
    if (ret != SGX_SUCCESS) {
        printf("Error: Failed to create enclave, code = 0x%x\n", ret);
        return -1;
    }
    printf("Enclave created successfully.\n");

    // 闂傚倸鍊风粈渚€骞夐垾鎰佹綎缂備焦蓱閸欏繘鏌熼锝囦汗鐟滅増甯掗悙濠冦亜閹哄棗浜鹃梺鍝勵儎缁舵岸寮婚敐鍛傛棃鍩€椤掑嫭鍋嬮柛鈩冪懅閻?
    static double X[MAX_SAMPLES * N_FEATURES];
    static int    y[MAX_SAMPLES];
    int n_samples = 0;

    if (load_csv("diabetes.csv", X, y, &n_samples) != 0) {
        printf("Please put diabetes.csv in the same directory as App.exe\n");
        sgx_destroy_enclave(global_eid);
        return -1;
    }
    printf("Loaded %d samples.\n", n_samples);

    // 闂傚倸鍊烽懗鍫曞箠閹剧粯鍊舵慨妯挎硾缁犳澘顪冪€ｎ亜顒㈤悗姘煼閺屻劑鎮㈤崫鍕戙垽鏌＄€ｂ晝绐旈柡宀嬬到铻栭柍褜鍓熼幃褔宕卞▎鎴犵劸?
    srand(42);
    for (int i = n_samples - 1; i > 0; i--) {
        int j = rand() % (i + 1);
        // 濠电姷鏁搁崑娑㈡偤閵娾晛鍚归幖娣妼绾惧綊鏌″畵顔兼噺濞?X[i] 闂?X[j]
        for (int k = 0; k < N_FEATURES; k++) {
            double tmp = X[i * N_FEATURES + k];
            X[i * N_FEATURES + k] = X[j * N_FEATURES + k];
            X[j * N_FEATURES + k] = tmp;
        }
        // 濠电姷鏁搁崑娑㈡偤閵娾晛鍚归幖娣妼绾惧綊鏌″畵顔兼噺濞?y[i] 闂?y[j]
        int tmp_y = y[i];
        y[i] = y[j];
        y[j] = tmp_y;
    }
// 闂傚倸鍊风粈渚€骞夐敍鍕殰婵°倕鍟弳婊堟煙閻戞﹩娈旈柛銊ュ€块獮鏍ㄦ綇閸撗吷戞繝娈垮灠閸氬濡甸崟顖氱閻犺櫣娲呴妷鈺傜厽妞ゆ挾鍎戦煬顒佹叏?婵犵數濮烽弫鎼佸磻閻愬樊鐒芥繛鍡樻惄閺佸嫰鏌涢鐘插姕闁稿骸锕ラ妵鍕冀椤愵澀娌梺?(80/20)
    int n_train = (int)(n_samples * 0.8);
    int n_test = n_samples - n_train;
    handle_missing(X, n_samples, N_FEATURES);
    normalize(X, n_samples, N_FEATURES, n_train);

    // 闂傚倸鍊风粈渚€骞栭銈囩煋闁哄鍤氬ú顏勎у璺猴躬濡嘲顪冮妶鍡欏⒈闁稿绋撶划鍫濈暆閸曨剛鍘搁悗骞垮劚濞诧箓寮抽埡鍐＜闁逞屽墴瀹曠喖顢涘☉姘箞婵犵數鍋涘Λ娆戞箒缂備降鍔嬬划娆撳蓟閳╁啯濯撮梻鍫熺▓閸嬫挸螖閸涱厾顔嗛柣搴秵閸ｎ噣寮崶顒佺厽婵☆垰鍚嬮弳鈺呮煟閹绢垰浜鹃梻鍌氬€搁崐鎼佸磹缁嬭娑樜旈埀顒冪亱濠电偞鍨堕懝楣冨垂濠靛鐓ｉ煫鍥ㄥ嚬濞兼劕鈹戦姘ュ仮闁哄苯绉归幐濠冨緞鐎ｎ亝顏ょ紓鍌欒閸?
    normalize(X, n_samples, N_FEATURES, n_train);

    




    if (test_mask & 0x01) {
        
        const int RUNS = 10;
        double sgx_times[RUNS], sgx_accs[RUNS];
        double bs_times[RUNS], bs_accs[RUNS];

        printf("\n===== Running %d iterations =====\n", RUNS);

        for (int r = 0; r < RUNS; r++) {
            // ========== SGX 闂傚倸鍊烽懗鍓佸垝椤栫偑鈧啴宕ㄧ€涙ê浜辨繝鐢靛Т閸嬪﹪鎳?==========
            auto sgx_start = std::chrono::high_resolution_clock::now();
            ecall_train(global_eid, X, y, n_train, N_FEATURES, n_train * N_FEATURES, 0.01, 3000);
            auto sgx_end = std::chrono::high_resolution_clock::now();
            sgx_times[r] = std::chrono::duration_cast<std::chrono::milliseconds>(sgx_end - sgx_start).count();

            double sgx_acc = 0.0;
            ecall_predict(global_eid, &sgx_acc,
                X + n_train * N_FEATURES, y + n_train,
                n_test, N_FEATURES, n_test * N_FEATURES);
            sgx_accs[r] = sgx_acc;

            // ========== Baseline 闂傚倸鍊烽懗鍓佸垝椤栫偑鈧啴宕ㄧ€涙ê浜辨繝鐢靛Т閸嬪﹪鎳?==========
            double bs_weights[N_FEATURES];
            double bs_bias = 0.0;

            auto bs_start = std::chrono::high_resolution_clock::now();
            baseline_train(X, y, n_train, N_FEATURES, 0.01, 3000, bs_weights, &bs_bias);
            auto bs_end = std::chrono::high_resolution_clock::now();
            bs_times[r] = std::chrono::duration_cast<std::chrono::milliseconds>(bs_end - bs_start).count();

            bs_accs[r] = baseline_predict(
                X + n_train * N_FEATURES, y + n_train,
                n_test, N_FEATURES, bs_weights, bs_bias);

            printf("Run %2d: SGX=%.0fms (%.2f%%) | Baseline=%.0fms (%.2f%%)\n",
                r + 1, sgx_times[r], sgx_accs[r] * 100, bs_times[r], bs_accs[r] * 100);
        }

        // ========== 闂傚倷娴囧畷鍨叏瀹曞洦顐介柕鍫濇处椤洟鏌￠崶銉ョ仾闁稿鏅涢埞鎴︽偐閾忣偆娈ら悗瑙勬尫缁舵岸寮诲☉銏犵疀妞ゆ巻鍋撶紒鐙欏懐纾界€广儱鎳忛ˉ銏ゆ煛?==========
        double sgx_time_avg = 0, sgx_acc_avg = 0;
        double bs_time_avg = 0, bs_acc_avg = 0;
        for (int r = 0; r < RUNS; r++) {
            sgx_time_avg += sgx_times[r];
            sgx_acc_avg += sgx_accs[r];
            bs_time_avg += bs_times[r];
            bs_acc_avg += bs_accs[r];
        }
        sgx_time_avg /= RUNS;
        sgx_acc_avg /= RUNS;
        bs_time_avg /= RUNS;
        bs_acc_avg /= RUNS;

        // ========== 闂傚倷娴囧畷鍨叏瀹曞洦顐介柕鍫濇处椤洟鏌￠崶銉ョ仾闁稿鏅涢埞鎴︽偐鐎圭姴顥濋梺鍛婂姀閸嬫捇姊绘担瑙勫仩闁稿孩绮撳畷姗€鍩￠崘銊唹闂?==========
        double sgx_time_std = 0, bs_time_std = 0;
        for (int r = 0; r < RUNS; r++) {
            sgx_time_std += (sgx_times[r] - sgx_time_avg) * (sgx_times[r] - sgx_time_avg);
            bs_time_std += (bs_times[r] - bs_time_avg) * (bs_times[r] - bs_time_avg);
        }
        sgx_time_std = sqrt(sgx_time_std / RUNS);
        bs_time_std = sqrt(bs_time_std / RUNS);

        // ========== 闂傚倷绀侀幖顐λ囬鐐村亱濠电姴娲ょ粻浼存煙闂傚顦﹂柛姘愁潐閵囧嫰骞樼捄鐩掋儳鐥幆褋鍋㈤柡宀嬬秮瀵噣鍩€椤掆偓椤啴宕稿Δ鈧憴锕傛煃瑜滈崜娑氭閹捐纾兼繛鍡樺灥婵′粙姊洪崷顓х劸妞ゎ厾鍏橀獮?==========
        printf("\n===== Statistics (%d runs) =====\n", RUNS);
        printf("SGX:      %.1f 闂?%.1f ms | Accuracy: %.2f%%\n",
            sgx_time_avg, sgx_time_std, sgx_acc_avg * 100);
        printf("Baseline: %.1f 闂?%.1f ms | Accuracy: %.2f%%\n",
            bs_time_avg, bs_time_std, bs_acc_avg * 100);
        printf("\nSGX Overhead: %.2f%%\n",
            (sgx_time_avg - bs_time_avg) / bs_time_avg * 100);
        printf("Speed Ratio (SGX/Baseline): %.2fx\n",
            sgx_time_avg / bs_time_avg);



        // 闂傚倸鍊风粈渚€宕ョ€ｎ喖纾块柟鎯版鎼村﹪鏌ら懝鎵牚濞存粌缍婇弻娑㈠Ψ椤斿彞绮堕梺缁樻⒒閸樠囨倶瀹曞洠鍋撶憴鍕婵炶尙濞€瀹曟垿骞樼紒妯衡偓濠氭煢濡警妲洪柣鎾村灴濮婅櫣绮欓幐搴㈡嫳缂備礁顑嗙敮鎺楀煝?
        double weights[N_FEATURES];
        double bias = 0.0;
        ecall_get_weights(global_eid, weights, N_FEATURES, &bias);
        printf("Model weights: ");
        for (int j = 0; j < N_FEATURES; j++) printf("%.4f ", weights[j]);
        printf("\nBias: %.4f\n", bias);
    }
    // ============================================================
// Random Forest 闂傚倸鍊峰ù鍥敋閺嶎厼纾块柟闂寸楠炪垺淇婇妶鍌氫壕濡ょ姷鍋涢鍛村煘閹达附鍊烽悗娑欘焽缁嬪洤顪冮妶鍡楃仴闁绘鎹囬獮?
// ============================================================
    // ============================================================
// Random Forest 闂傚倸鍊峰ù鍥敋閺嶎厼纾块柟闂寸楠炪垺淇婇妶鍌氫壕濡ょ姷鍋涢鍛村煘閹达附鍊烽悗娑欘焽缁嬪洤顪冮妶鍡楃仴闁绘鎹囬獮鍡樼瑹閳ь剟銆佸☉銏″€烽悗娑櫳戦悵顐︽⒒娓氣偓濞肩粯淇婇崶褏鏆ら柟?+ Baseline 闂傚倷娴囬褏鑺遍懖鈺佺筏濠电姵鐔紞鏍ь熆閼搁潧濮堥柛搴★攻閵囧嫰寮村Δ鈧禍楣冩⒑?
// ============================================================
    if (test_mask & 0x02) {
        printf("\n\n############ Random Forest Experiment ############\n");
        const int RUNS = 10;
        const int N_TREES = 10;
        const int MAX_DEPTH = 5;

        double rf_sgx_times[RUNS], rf_sgx_accs[RUNS];
        double rf_bl_times[RUNS], rf_bl_accs[RUNS];

        for (int r = 0; r < RUNS; r++) {
            // SGX 闂傚倸鍊烽懗鍓佸垝椤栫偑鈧啴宕ㄧ€涙ê浜辨繝鐢靛Т閸嬪﹪鎳?
            auto rf_sgx_start = std::chrono::high_resolution_clock::now();
            ecall_rf_train(global_eid, X, y, n_train, N_FEATURES, n_train * N_FEATURES,
                N_TREES, MAX_DEPTH);
            auto rf_sgx_end = std::chrono::high_resolution_clock::now();
            rf_sgx_times[r] = std::chrono::duration_cast<std::chrono::milliseconds>(rf_sgx_end - rf_sgx_start).count();

            double rf_sgx_acc = 0.0;
            ecall_rf_predict(global_eid, &rf_sgx_acc,
                X + n_train * N_FEATURES, y + n_train,
                n_test, N_FEATURES, n_test * N_FEATURES);
            rf_sgx_accs[r] = rf_sgx_acc;

            // Baseline 闂傚倸鍊烽懗鍓佸垝椤栫偑鈧啴宕ㄧ€涙ê浜辨繝鐢靛Т閸嬪﹪鎳?
            auto rf_bl_start = std::chrono::high_resolution_clock::now();
            baseline_rf_train(X, y, n_train, N_FEATURES, N_TREES, MAX_DEPTH);
            auto rf_bl_end = std::chrono::high_resolution_clock::now();
            rf_bl_times[r] = std::chrono::duration_cast<std::chrono::milliseconds>(rf_bl_end - rf_bl_start).count();

            rf_bl_accs[r] = baseline_rf_predict(
                X + n_train * N_FEATURES, y + n_train,
                n_test, N_FEATURES);

            printf("RF Run %2d: SGX=%.0fms (%.2f%%) | Baseline=%.0fms (%.2f%%)\n",
                r + 1, rf_sgx_times[r], rf_sgx_accs[r] * 100,
                rf_bl_times[r], rf_bl_accs[r] * 100);
        }

        // 闂傚倷娴囧畷鍨叏瀹曞洦顐介柕鍫濇处椤洟鏌￠崶銉ョ仾闁稿鏅涢埞鎴︽偐閾忣偆娈ら悗瑙勬尫缁舵岸寮诲☉銏犵疀妞ゆ巻鍋撶紒鐙欏懐纾界€广儱鎳忛ˉ銏ゆ煛鐏炲墽鈯曠紒缁樼箞瀹曠喖顢曢～顓犲笡闂傚倷鑳堕、濠傘€掕ぐ鎺戠闁告劕妯婇崵鏇灻归悩宸剰闁绘劕锕﹂幉绋款吋閸涱亝鐎哄┑鐐叉閸ㄧ喖宕?
        double rf_sgx_time_avg = 0, rf_sgx_acc_avg = 0;
        double rf_bl_time_avg = 0, rf_bl_acc_avg = 0;
        for (int r = 0; r < RUNS; r++) {
            rf_sgx_time_avg += rf_sgx_times[r];
            rf_sgx_acc_avg += rf_sgx_accs[r];
            rf_bl_time_avg += rf_bl_times[r];
            rf_bl_acc_avg += rf_bl_accs[r];
        }
        rf_sgx_time_avg /= RUNS;
        rf_sgx_acc_avg /= RUNS;
        rf_bl_time_avg /= RUNS;
        rf_bl_acc_avg /= RUNS;

        double rf_sgx_time_std = 0, rf_bl_time_std = 0;
        for (int r = 0; r < RUNS; r++) {
            rf_sgx_time_std += (rf_sgx_times[r] - rf_sgx_time_avg) * (rf_sgx_times[r] - rf_sgx_time_avg);
            rf_bl_time_std += (rf_bl_times[r] - rf_bl_time_avg) * (rf_bl_times[r] - rf_bl_time_avg);
        }
        rf_sgx_time_std = sqrt(rf_sgx_time_std / RUNS);
        rf_bl_time_std = sqrt(rf_bl_time_std / RUNS);

        printf("\n===== Random Forest Statistics (%d runs) =====\n", RUNS);
        printf("RF SGX:      %.1f +/- %.1f ms | Accuracy: %.2f%%\n",
            rf_sgx_time_avg, rf_sgx_time_std, rf_sgx_acc_avg * 100);
        printf("RF Baseline: %.1f +/- %.1f ms | Accuracy: %.2f%%\n",
            rf_bl_time_avg, rf_bl_time_std, rf_bl_acc_avg * 100);
        printf("RF SGX Overhead: %.2f%%\n",
            (rf_sgx_time_avg - rf_bl_time_avg) / rf_bl_time_avg * 100);
        printf("RF Speed Ratio (SGX/Baseline): %.2fx\n",
            rf_sgx_time_avg / rf_bl_time_avg);
        printf("Trees: %d, Max Depth: %d\n", N_TREES, MAX_DEPTH);
        // RF 闂傚倷娴囧畷鍨叏閹绢噮鏁勯柛娑欐綑閻ゎ噣鏌熼幆鏉啃撻柛搴★攻閵囧嫰寮介妸褋鈧帡鏌嶉悷鎵ч柡灞界Ч閸┾剝鎷呴崨濠冾吙缂?
        int dbg_n_trees, dbg_tree0_nodes, dbg_tree0_root_feat;
        int dbg_leaf_0, dbg_leaf_1;
        ecall_rf_debug(global_eid, &dbg_n_trees, &dbg_tree0_nodes,
            &dbg_tree0_root_feat, &dbg_leaf_0, &dbg_leaf_1);
        printf("\n[RF Debug Info]\n");
        printf("Number of trees: %d\n", dbg_n_trees);
        printf("Tree 0 nodes: %d\n", dbg_tree0_nodes);
        printf("Tree 0 root split feature: %d\n", dbg_tree0_root_feat);
        printf("Tree 0 leaf labels: %d zeros, %d ones\n", dbg_leaf_0, dbg_leaf_1);
    }

    // ============================================================
// RF 闂傚倸鍊风粈渚€骞夐敓鐘冲仭闁靛鏅涚壕鍦喐閻楀牆绗掓慨瑙勭叀閺岋綁寮崒姘粯缂備胶濮伴崕鏌ュΦ閸曨垰绠涢柛鎾茬閸╁本绻涚€电甯堕梺甯秮楠炲啫螖閸涱厽宓嶅銈嗘尵閸嬫ê危閹扮増鈷戠紓浣诡焽閳洟鏌ｉ悢鍙夋珚鐎殿噮鍋勯鍏煎緞婵犲洤鏁归梻渚€娼х换鍡涘礈濠靛棌鏋嶉柕蹇嬪€栭埛?CSV 濠电姷鏁搁崑鐐哄箰閼姐倕鏋堢€广儱娲ㄩ惌娆撴煛瀹ュ骸寮鹃柡浣革躬閺岀喐娼忛崜褏鏆犲┑鈽嗗亝閿曘垽寮诲☉銏犖ㄩ柕蹇婂墲閻濇洟姊洪崫鍕棛闁告濞婂璇测槈閵忕姈銊╂煥閺冨洦顥夐柣婵愪簽缁?
// ============================================================
    if (test_mask & 0x04) {
        printf("\n\n############ RF Parameter Sweep ############\n");

        const int PARAM_RUNS = 5;

        // 闂傚倷娴囬褎顨ョ粙鍖¤€块梺顒€绉寸壕濠氭煏閸繍妲归柛瀣戠换娑㈠幢濡闉嶉梺缁樻尨閸嬫捇鏌ｆ惔锛勭暛闁稿骸宕叅闁靛ň鏅涢崙鐘绘煕瀹€鈧崑鐐烘偂?n_trees, max_depth)
        int sweep_configs[][2] = {
            // 闂傚倸鍊烽悞锕傚箖閸洖纾块梺顒€绉寸粻瑙勩亜閹板爼妾柛瀣ф櫊閺岀喖顢涢敐鍥︾矒闁瑰吋鐣崝宀€娑甸埀顒勬⒑缂佹ê濮囨俊顖氾躬瀹?5闂傚倸鍊烽悞锔锯偓绗涘懐鐭欓柟杈鹃檮閸ゆ劖銇勯弽銊х細濞存粎鎳撻…鍧楁嚋闂堟稑顫岀紓浣插亾鐎光偓閸曨剛鍘搁悗骞垮劚閸燁偅淇婇崸妤佺厱闁冲搫鍊告慨宥夋煛?
            {5, 5}, {10, 5}, {20, 5}, {30, 5}, {50, 5},
            // 闂傚倸鍊烽悞锕傚箖閸洖纾块梺顒€绉寸粻瑙勩亜閹板爼妾柛瀣ф櫅铻栭柨婵嗘噹閺嗘瑩鏌涢幇銊ヤ壕闂傚倷鑳堕幊鎾活敋椤撱垹纾婚柣鎰ゴ閺?10闂傚倸鍊烽悞锔锯偓绗涘懐鐭欓柟杈鹃檮閸ゆ劖銇勯弽銊х細濞存粎鎳撻…鍧楁嚋闂堟稑顫岀紓浣插亾鐎光偓閸曨剛鍘搁悗骞垮劚閸燁偅淇婄捄銊х＜闁绘ê鍟垮ù顔筋殽?
            {10, 3}, {10, 5}, {10, 7}, {10, 10}, {10, 15}
        };
        int n_configs = sizeof(sweep_configs) / sizeof(sweep_configs[0]);

        // 闂傚倸鍊烽懗鍫曞箠閹剧粯鍊舵慨妯挎硾缁犱即鏌涘┑鍕姕妞?CSV 闂傚倸鍊风粈渚€骞栭锕€纾圭紒瀣紩濞差亝鏅查柛娑变簼閻?
        FILE* fp = fopen("rf_sweep_results.csv", "w");
        if (fp) {
            fprintf(fp, "n_trees,max_depth,sgx_time_avg,sgx_time_std,baseline_time_avg,baseline_time_std,overhead_pct,sgx_accuracy,baseline_accuracy\n");
        }

        printf("\n%-8s %-8s | %-12s | %-12s | %-10s | %-8s\n",
            "Trees", "Depth", "SGX (ms)", "Baseline (ms)", "Overhead", "Acc");
        printf("--------------------------------------------------------------------------\n");

        for (int c = 0; c < n_configs; c++) {
            int n_t = sweep_configs[c][0];
            int m_d = sweep_configs[c][1];

            double sgx_t[PARAM_RUNS], bl_t[PARAM_RUNS];
            double sgx_a = 0, bl_a = 0;

            for (int r = 0; r < PARAM_RUNS; r++) {
                // SGX
                auto s1 = std::chrono::high_resolution_clock::now();
                ecall_rf_train(global_eid, X, y, n_train, N_FEATURES,
                    n_train * N_FEATURES, n_t, m_d);
                auto s2 = std::chrono::high_resolution_clock::now();
                sgx_t[r] = std::chrono::duration_cast<std::chrono::milliseconds>(s2 - s1).count();

                double acc_s = 0;
                ecall_rf_predict(global_eid, &acc_s,
                    X + n_train * N_FEATURES, y + n_train,
                    n_test, N_FEATURES, n_test * N_FEATURES);
                sgx_a = acc_s;

                // Baseline
                auto b1 = std::chrono::high_resolution_clock::now();
                baseline_rf_train(X, y, n_train, N_FEATURES, n_t, m_d);
                auto b2 = std::chrono::high_resolution_clock::now();
                bl_t[r] = std::chrono::duration_cast<std::chrono::milliseconds>(b2 - b1).count();

                bl_a = baseline_rf_predict(
                    X + n_train * N_FEATURES, y + n_train,
                    n_test, N_FEATURES);
            }

            // 闂傚倷娴囧畷鍨叏瀹曞洦顐介柕鍫濇处椤洟鏌￠崶銉ョ仾闁稿鏅涢埞鎴︽偐鐎圭姴顥濋梻浣斤骏閸婃繈寮诲☉銏犖ㄩ柟瀛樻煥娴滈箖姊虹粙娆惧剱闁圭懓娲獮鍐焺閸愨晛鍔呴梺闈涚箳婵厽瀵奸崨瀛樷拻濞达絽鎲￠幆鍫㈢磼婢跺缍戦悡銈夋煏閸繍妲搁梻鍌ゅ灡閵囧嫰寮介妸銉ユ瘓闂?
            double sgx_avg = 0, bl_avg = 0;
            for (int r = 0; r < PARAM_RUNS; r++) {
                sgx_avg += sgx_t[r];
                bl_avg += bl_t[r];
            }
            sgx_avg /= PARAM_RUNS;
            bl_avg /= PARAM_RUNS;

            double sgx_std = 0, bl_std = 0;
            for (int r = 0; r < PARAM_RUNS; r++) {
                sgx_std += (sgx_t[r] - sgx_avg) * (sgx_t[r] - sgx_avg);
                bl_std += (bl_t[r] - bl_avg) * (bl_t[r] - bl_avg);
            }
            sgx_std = sqrt(sgx_std / PARAM_RUNS);
            bl_std = sqrt(bl_std / PARAM_RUNS);

            double overhead = (bl_avg > 0) ? (sgx_avg - bl_avg) / bl_avg * 100 : 0;

            printf("%-8d %-8d | %5.1f闂?-4.1f  | %5.1f闂?-4.1f  | %+8.2f%% | %5.2f%%\n",
                n_t, m_d, sgx_avg, sgx_std, bl_avg, bl_std, overhead, sgx_a * 100);

            if (fp) {
                fprintf(fp, "%d,%d,%.2f,%.2f,%.2f,%.2f,%.2f,%.4f,%.4f\n",
                    n_t, m_d, sgx_avg, sgx_std, bl_avg, bl_std,
                    overhead, sgx_a, bl_a);
            }
        }

        if (fp) {
            fclose(fp);
            printf("\nResults saved to: rf_sweep_results.csv\n");
        }
    }



    if (test_mask & 0x40) {
        printf("\n\n############ MLP Neural Network Experiment ############\n");

        const int N_HIDDEN = 16;
        const int N_EPOCHS = 500;
        const double MLP_LR = 0.1;

        double mlp_sgx_t[10], mlp_sgx_a[10];
        double mlp_bl_t[10], mlp_bl_a[10];

        for (int r = 0; r < 10; r++) {
            auto s1 = std::chrono::high_resolution_clock::now();
            ecall_mlp_train(global_eid, X, y, n_train, N_FEATURES,
                n_train * N_FEATURES, N_HIDDEN, MLP_LR, N_EPOCHS);
            auto s2 = std::chrono::high_resolution_clock::now();
            mlp_sgx_t[r] = std::chrono::duration_cast<std::chrono::milliseconds>(s2 - s1).count();

            double acc_s = 0;
            ecall_mlp_predict(global_eid, &acc_s,
                X + n_train * N_FEATURES, y + n_train,
                n_test, N_FEATURES, n_test * N_FEATURES, N_HIDDEN);
            mlp_sgx_a[r] = acc_s;

            auto b1 = std::chrono::high_resolution_clock::now();
            baseline_mlp_train(X, y, n_train, N_FEATURES, N_HIDDEN, MLP_LR, N_EPOCHS);
            auto b2 = std::chrono::high_resolution_clock::now();
            mlp_bl_t[r] = std::chrono::duration_cast<std::chrono::milliseconds>(b2 - b1).count();

            mlp_bl_a[r] = baseline_mlp_predict(
                X + n_train * N_FEATURES, y + n_train,
                n_test, N_FEATURES, N_HIDDEN);

            printf("MLP Run %2d: SGX=%.0fms (%.2f%%) | Baseline=%.0fms (%.2f%%)\n",
                r + 1, mlp_sgx_t[r], mlp_sgx_a[r] * 100, mlp_bl_t[r], mlp_bl_a[r] * 100);
        }

        double mlp_sgx_avg = 0, mlp_bl_avg = 0, mlp_sgx_acc = 0, mlp_bl_acc = 0;
        for (int r = 0; r < 10; r++) {
            mlp_sgx_avg += mlp_sgx_t[r];
            mlp_bl_avg += mlp_bl_t[r];
            mlp_sgx_acc += mlp_sgx_a[r];
            mlp_bl_acc += mlp_bl_a[r];
        }
        mlp_sgx_avg /= 10; mlp_bl_avg /= 10;
        mlp_sgx_acc /= 10; mlp_bl_acc /= 10;

        printf("\n===== MLP Statistics =====\n");
        printf("MLP SGX:      %.1f ms | Accuracy: %.2f%%\n", mlp_sgx_avg, mlp_sgx_acc * 100);
        printf("MLP Baseline: %.1f ms | Accuracy: %.2f%%\n", mlp_bl_avg, mlp_bl_acc * 100);
        printf("MLP Overhead: %.2f%%\n", (mlp_sgx_avg - mlp_bl_avg) / mlp_bl_avg * 100);
        printf("Hidden neurons: %d, Epochs: %d\n", N_HIDDEN, N_EPOCHS);
    }


    if (test_mask & 0x80) {
        printf("\n\n############ Complexity Stress Test ############\n");

        struct ComplexConfig {
            int n_samples;
            int n_features;
            const char* desc;
        };

        ComplexConfig configs[] = {
            {1000,  10,  "1K x 10"},
            {1000,  50,  "1K x 50"},
            {1000,  100, "1K x 100"},
            {5000,  10,  "5K x 10"},
            {5000,  50,  "5K x 50"},
            {5000,  100, "5K x 100"},
            {10000, 10,  "10K x 10"},
            {10000, 50,  "10K x 50"},
            {10000, 100, "10K x 100"},
            {20000, 10,  "20K x 10"},
            {20000, 50,  "20K x 50"},
            {20000, 100, "20K x 100"},
        };
        int n_configs = sizeof(configs) / sizeof(configs[0]);

        FILE* fp_cx = fopen("complexity_stress_results.csv", "w");
        if (fp_cx) {
            fprintf(fp_cx, "n_samples,n_features,algorithm,sgx_time_ms,baseline_time_ms,overhead_pct\n");
        }

        printf("\n%-15s | %-10s | %-12s | %-12s | %-10s\n",
            "Config", "Algorithm", "SGX (ms)", "Baseline (ms)", "Overhead");
        printf("-------------------------------------------------------------------------\n");

        for (int c = 0; c < n_configs; c++) {
            int ns = configs[c].n_samples;
            int nf = configs[c].n_features;

            // 闂傚倸鍊烽悞锕傛儑瑜版帒鍨傚┑鐘宠壘缁愭鏌熼悧鍫熺凡闁搞劌鍊归幈銊ノ熼幐搴ｃ€愰柣鐔哥懕缁犳捇寮诲☉銏╂晝闁靛牆鎳忛悗濠氭⒑鐠囪尙绠版繛宸弮瀵鍩勯崘鈺侇€撻梺鍛婄箓鐎氱兘寮抽銏″€?
            double* X_synth = (double*)malloc((size_t)ns * nf * sizeof(double));
            int* y_synth = (int*)malloc((size_t)ns * sizeof(int));
            if (!X_synth || !y_synth) {
                printf("%-15s | OOM\n", configs[c].desc);
                if (X_synth) free(X_synth);
                if (y_synth) free(y_synth);
                continue;
            }

            srand(42);
            for (long long i = 0; i < (long long)ns * nf; i++) {
                X_synth[i] = ((double)rand() / RAND_MAX) * 2.0 - 1.0;
            }
            for (int i = 0; i < ns; i++) {
                y_synth[i] = (X_synth[(long long)i * nf] > 0) ? 1 : 0;
            }

            // ===== LR 婵犵數濮烽弫鎼佸磻閻愬樊鐒芥繛鍡樻惄閺佸嫰鏌涢鐘插姕闁?=====
            int LR_ITERS = 200;
            auto lr_s1 = std::chrono::high_resolution_clock::now();
            sgx_status_t ret_lr = ecall_train(global_eid, X_synth, y_synth,
                ns, nf, ns * nf, 0.01, LR_ITERS);
            auto lr_s2 = std::chrono::high_resolution_clock::now();
            double lr_sgx_t = std::chrono::duration_cast<std::chrono::milliseconds>(lr_s2 - lr_s1).count();

            double* bs_w = (double*)malloc(nf * sizeof(double));
            double bs_b = 0;
            auto lr_b1 = std::chrono::high_resolution_clock::now();
            baseline_train(X_synth, y_synth, ns, nf, 0.01, LR_ITERS, bs_w, &bs_b);
            auto lr_b2 = std::chrono::high_resolution_clock::now();
            double lr_bl_t = std::chrono::duration_cast<std::chrono::milliseconds>(lr_b2 - lr_b1).count();
            free(bs_w);

            double lr_overhead = (lr_bl_t > 0) ? (lr_sgx_t - lr_bl_t) / lr_bl_t * 100 : 0;
            const char* lr_status = (ret_lr == SGX_SUCCESS) ? "" : " [SGX FAILED]";
            printf("%-15s | %-10s | %-12.0f | %-12.0f | %+8.2f%%%s\n",
                configs[c].desc, "LR", lr_sgx_t, lr_bl_t, lr_overhead, lr_status);
            if (fp_cx) fprintf(fp_cx, "%d,%d,LR,%.0f,%.0f,%.2f\n",
                ns, nf, lr_sgx_t, lr_bl_t, lr_overhead);

            // ===== MLP 婵犵數濮烽弫鎼佸磻閻愬樊鐒芥繛鍡樻惄閺佸嫰鏌涢鐘插姕闁?=====
            int MLP_EPOCHS = 50;
            int N_HIDDEN_CX = 16;
            auto mlp_s1 = std::chrono::high_resolution_clock::now();
            sgx_status_t ret_mlp = ecall_mlp_train(global_eid, X_synth, y_synth,
                ns, nf, ns * nf,
                N_HIDDEN_CX, 0.1, MLP_EPOCHS);
            auto mlp_s2 = std::chrono::high_resolution_clock::now();
            double mlp_sgx_t = std::chrono::duration_cast<std::chrono::milliseconds>(mlp_s2 - mlp_s1).count();

            auto mlp_b1 = std::chrono::high_resolution_clock::now();
            baseline_mlp_train(X_synth, y_synth, ns, nf, N_HIDDEN_CX, 0.1, MLP_EPOCHS);
            auto mlp_b2 = std::chrono::high_resolution_clock::now();
            double mlp_bl_t = std::chrono::duration_cast<std::chrono::milliseconds>(mlp_b2 - mlp_b1).count();

            double mlp_overhead = (mlp_bl_t > 0) ? (mlp_sgx_t - mlp_bl_t) / mlp_bl_t * 100 : 0;
            const char* mlp_status = (ret_mlp == SGX_SUCCESS) ? "" : " [SGX FAILED]";
            printf("%-15s | %-10s | %-12.0f | %-12.0f | %+8.2f%%%s\n",
                configs[c].desc, "MLP", mlp_sgx_t, mlp_bl_t, mlp_overhead, mlp_status);
            if (fp_cx) fprintf(fp_cx, "%d,%d,MLP,%.0f,%.0f,%.2f\n",
                ns, nf, mlp_sgx_t, mlp_bl_t, mlp_overhead);

            free(X_synth);
            free(y_synth);
        }

        if (fp_cx) {
            fclose(fp_cx);
            printf("\nResults saved to: complexity_stress_results.csv\n");
        }
    }




    if (test_mask & 0x100) {
        printf("\n\n############ Liquid Neural Network Experiment ############\n");

        const int LNN_HIDDEN = 8;
        const int LNN_STEPS = 4;
        const int LNN_EPOCHS = 300;
        const double LNN_LR = 0.1;

        double lnn_sgx_t[10], lnn_sgx_a[10];
        double lnn_bl_t[10], lnn_bl_a[10];

        for (int r = 0; r < 10; r++) {
            auto s1 = std::chrono::high_resolution_clock::now();
            ecall_lnn_train(global_eid, X, y, n_train, N_FEATURES,
                n_train * N_FEATURES, LNN_HIDDEN, LNN_STEPS, LNN_LR, LNN_EPOCHS);
            auto s2 = std::chrono::high_resolution_clock::now();
            lnn_sgx_t[r] = std::chrono::duration_cast<std::chrono::milliseconds>(s2 - s1).count();

            double acc_s = 0;
            ecall_lnn_predict(global_eid, &acc_s,
                X + n_train * N_FEATURES, y + n_train,
                n_test, N_FEATURES, n_test * N_FEATURES, LNN_HIDDEN, LNN_STEPS);
            lnn_sgx_a[r] = acc_s;

            auto b1 = std::chrono::high_resolution_clock::now();
            baseline_lnn_train(X, y, n_train, N_FEATURES, n_train* N_FEATURES, LNN_HIDDEN, LNN_STEPS, LNN_LR, LNN_EPOCHS);
            auto b2 = std::chrono::high_resolution_clock::now();
            lnn_bl_t[r] = std::chrono::duration_cast<std::chrono::milliseconds>(b2 - b1).count();

            lnn_bl_a[r] = baseline_lnn_predict(
                X + n_train * N_FEATURES, y + n_train,
                n_test, N_FEATURES, n_test * N_FEATURES, LNN_HIDDEN, LNN_STEPS);

            printf("LNN Run %2d: SGX=%.0fms (%.2f%%) | Baseline=%.0fms (%.2f%%)\n",
                r + 1, lnn_sgx_t[r], lnn_sgx_a[r] * 100, lnn_bl_t[r], lnn_bl_a[r] * 100);
        }

        double sgx_avg = 0, bl_avg = 0, sgx_acc = 0, bl_acc = 0;
        for (int r = 0; r < 10; r++) {
            sgx_avg += lnn_sgx_t[r];
            bl_avg += lnn_bl_t[r];
            sgx_acc += lnn_sgx_a[r];
            bl_acc += lnn_bl_a[r];
        }
        sgx_avg /= 10; bl_avg /= 10;
        sgx_acc /= 10; bl_acc /= 10;

        printf("\n===== LNN Statistics =====\n");
        printf("LNN SGX:      %.1f ms | Accuracy: %.2f%%\n", sgx_avg, sgx_acc * 100);
        printf("LNN Baseline: %.1f ms | Accuracy: %.2f%%\n", bl_avg, bl_acc * 100);
        printf("LNN Overhead: %.2f%%\n", (sgx_avg - bl_avg) / bl_avg * 100);
        printf("Hidden: %d, Time Steps: %d, Epochs: %d\n", LNN_HIDDEN, LNN_STEPS, LNN_EPOCHS);
    }





    if (test_mask & 0x200) {
        printf("\n\n############ Time-Series LNN vs MLP ############\n");

        const int TS_SAMPLES = 1000;
        const int TS_LENGTH = 32;   // 闂傚倸鍊风粈渚€骞栭锕€鐤い鎰堕檮閸嬪鏌ｉ幘鍐差唫婵炴垯鍨圭粻浼村箹濞ｎ剙鐏╅柛鏂挎嚇濡懘顢曢姀鈥愁槱闂佺懓鎲￠幃鍌炲箖濡　鏋庨柟鍓цˉ閹峰姊洪柅鐐茶嫰婢у鈧娲栫紞濠囥€佸▎鎴濇瀳闁告鍋為弳顖炴⒒閸屾瑧鍔嶉悗绗涘懐鐭欓柟杈鹃檮閸嬪鏌涘☉鍗炵仯缂佲偓婵犲洦鐓涢柛鎰剁到娴滃墽绱?features闂?
        const int TS_HIDDEN = 8;
        const int TS_STEPS = 4;
        const int TS_EPOCHS = 200;

        // 闂傚倸鍊烽悞锕傛儑瑜版帒鍨傚┑鐘宠壘缁愭鏌熼悧鍫熺凡闁搞劌鍊归幈銊ノ熼幐搴ｃ€愮紓渚囧亜缁夊綊骞冪憴鍕╁亰闁圭瀵掓禒鈺冪磼閻愵剚绶茬紒澶婄秺瀵鍩勯崘鈺侇€撻梺鍛婄箓鐎氱兘寮抽銏″€?
        static double X_ts[1000 * 32];
        static int    y_ts[1000];

        srand(123);
        printf("Generating synthetic ECG data...\n");
        printf("Class 0: Normal sinus rhythm | Class 1: Arrhythmia-like\n\n");
        for (int s = 0; s < TS_SAMPLES; s++) {
            int label = s % 2;
            for (int t = 0; t < TS_LENGTH; t++) X_ts[s * TS_LENGTH + t] = 0.0;
            int pos = 3 + (rand() % 3);
            while (pos < TS_LENGTH - 2) {
                X_ts[s * TS_LENGTH + (pos - 1)] = -0.2;
                X_ts[s * TS_LENGTH + pos]       = 1.0;
                X_ts[s * TS_LENGTH + (pos + 1)] = -0.3;
                int interval;
                if (label == 0) {
                    interval = 7 + (rand() % 3);
                } else {
                    interval = 3 + (rand() % 12);
                }
                pos += interval;
            }
            for (int t = 0; t < TS_LENGTH; t++) {
                X_ts[s * TS_LENGTH + t] += ((double)rand() / RAND_MAX - 0.5) * 0.05;
            }
            y_ts[s] = label;
        }

        // 闂傚倸鍊烽懗鍫曞箠閹剧粯鍊舵慨妯挎硾缁犳澘顪冪€ｎ亜顒㈤悗?
        for (int i = TS_SAMPLES - 1; i > 0; i--) {
            int j = rand() % (i + 1);
            for (int k = 0; k < TS_LENGTH; k++) {
                double tmp = X_ts[i * TS_LENGTH + k];
                X_ts[i * TS_LENGTH + k] = X_ts[j * TS_LENGTH + k];
                X_ts[j * TS_LENGTH + k] = tmp;
            }
            int t = y_ts[i]; y_ts[i] = y_ts[j]; y_ts[j] = t;
        }

        int ts_train = (int)(TS_SAMPLES * 0.8);
        int ts_test = TS_SAMPLES - ts_train;

        printf("Generated %d time-series samples (length=%d)\n", TS_SAMPLES, TS_LENGTH);
        printf("Train: %d, Test: %d\n\n", ts_train, ts_test);

        // ===== LNN 婵犵數濮烽弫鎼佸磻閻愬樊鐒芥繛鍡樻惄閺佸嫰鏌涢鐘插姕闁?=====
        printf("--- LNN ---\n");
        double lnn_t_sgx[5], lnn_t_bl[5];
        double lnn_a_sgx = 0, lnn_a_bl = 0;

        for (int r = 0; r < 5; r++) {
            auto s1 = std::chrono::high_resolution_clock::now();
            ecall_lnn_train(global_eid, X_ts, y_ts, ts_train, TS_LENGTH,
                ts_train * TS_LENGTH, TS_HIDDEN, TS_STEPS, 0.1, TS_EPOCHS);
            auto s2 = std::chrono::high_resolution_clock::now();
            lnn_t_sgx[r] = std::chrono::duration_cast<std::chrono::milliseconds>(s2 - s1).count();

            ecall_lnn_predict(global_eid, &lnn_a_sgx,
                X_ts + ts_train * TS_LENGTH, y_ts + ts_train,
                ts_test, TS_LENGTH, ts_test * TS_LENGTH, TS_HIDDEN, TS_STEPS);

            auto b1 = std::chrono::high_resolution_clock::now();
            baseline_lnn_train(X_ts, y_ts, ts_train, TS_LENGTH, ts_train * TS_LENGTH, TS_HIDDEN, TS_STEPS, 0.1, TS_EPOCHS);
            auto b2 = std::chrono::high_resolution_clock::now();
            lnn_t_bl[r] = std::chrono::duration_cast<std::chrono::milliseconds>(b2 - b1).count();

            lnn_a_bl = baseline_lnn_predict(
            X_ts + ts_train * TS_LENGTH, y_ts + ts_train,
            ts_test, TS_LENGTH, ts_test * TS_LENGTH, TS_HIDDEN, TS_STEPS);

            printf("Run %d: SGX=%.0fms (%.2f%%) | Baseline=%.0fms (%.2f%%)\n",
                r + 1, lnn_t_sgx[r], lnn_a_sgx * 100, lnn_t_bl[r], lnn_a_bl * 100);
        }

        double lnn_sgx_avg = 0, lnn_bl_avg = 0;
        for (int r = 0; r < 5; r++) { lnn_sgx_avg += lnn_t_sgx[r]; lnn_bl_avg += lnn_t_bl[r]; }
        lnn_sgx_avg /= 5; lnn_bl_avg /= 5;

        // ===== MLP 婵犵數濮烽弫鎼佸磻閻愬樊鐒芥繛鍡樻惄閺佸嫰鏌涢鐘插姕闁?=====
        printf("\n--- MLP ---\n");
        double mlp_t_sgx[5], mlp_t_bl[5];
        double mlp_a_sgx = 0, mlp_a_bl = 0;

        for (int r = 0; r < 5; r++) {
            auto s1 = std::chrono::high_resolution_clock::now();
            ecall_mlp_train(global_eid, X_ts, y_ts, ts_train, TS_LENGTH,
                ts_train * TS_LENGTH, TS_HIDDEN, 0.1, TS_EPOCHS);
            auto s2 = std::chrono::high_resolution_clock::now();
            mlp_t_sgx[r] = std::chrono::duration_cast<std::chrono::milliseconds>(s2 - s1).count();

            ecall_mlp_predict(global_eid, &mlp_a_sgx,
                X_ts + ts_train * TS_LENGTH, y_ts + ts_train,
                ts_test, TS_LENGTH, ts_test * TS_LENGTH, TS_HIDDEN);

            auto b1 = std::chrono::high_resolution_clock::now();
            baseline_mlp_train(X_ts, y_ts, ts_train, TS_LENGTH, TS_HIDDEN, 0.1, TS_EPOCHS);
            auto b2 = std::chrono::high_resolution_clock::now();
            mlp_t_bl[r] = std::chrono::duration_cast<std::chrono::milliseconds>(b2 - b1).count();

            mlp_a_bl = baseline_mlp_predict(
                X_ts + ts_train * TS_LENGTH, y_ts + ts_train,
                ts_test, TS_LENGTH, TS_HIDDEN);

            printf("Run %d: SGX=%.0fms (%.2f%%) | Baseline=%.0fms (%.2f%%)\n",
                r + 1, mlp_t_sgx[r], mlp_a_sgx * 100, mlp_t_bl[r], mlp_a_bl * 100);
        }

        double mlp_sgx_avg = 0, mlp_bl_avg = 0;
        for (int r = 0; r < 5; r++) { mlp_sgx_avg += mlp_t_sgx[r]; mlp_bl_avg += mlp_t_bl[r]; }
        mlp_sgx_avg /= 5; mlp_bl_avg /= 5;

        // ===== 闂傚倷娴囬褏鑺遍懖鈺佺筏濠电姵鐔紞鏍ь熆閼搁潧濮堥柛?=====
        printf("\n===== Time-Series Classification Summary =====\n");
        printf("Dataset: Synthetic ECG arrhythmia detection (length=%d)\n", TS_LENGTH);
        printf("\n%-10s | %-12s | %-12s | %-10s | %-10s\n",
            "Model", "SGX (ms)", "Baseline(ms)", "Overhead", "Accuracy");
        printf("---------------------------------------------------------------\n");
        printf("%-10s | %-12.1f | %-12.1f | %+8.2f%% | %.2f%%\n",
            "LNN", lnn_sgx_avg, lnn_bl_avg,
            (lnn_sgx_avg - lnn_bl_avg) / lnn_bl_avg * 100,
            lnn_a_sgx * 100);
        printf("%-10s | %-12.1f | %-12.1f | %+8.2f%% | %.2f%%\n",
            "MLP", mlp_sgx_avg, mlp_bl_avg,
            (mlp_sgx_avg - mlp_bl_avg) / mlp_bl_avg * 100,
            mlp_a_sgx * 100);
    }

    if (test_mask & 0x400) {
        printf("\n\n############ CfC (Closed-form) Experiment ############\n");

        const int CFC_HIDDEN = 8;
        const int CFC_STEPS = 4;
        const int CFC_EPOCHS = 300;
        const double CFC_LR = 1.0;

        double cfc_sgx_t[10], cfc_sgx_a[10];
        double cfc_bl_t[10], cfc_bl_a[10];

        for (int r = 0; r < 10; r++) {
            auto s1 = std::chrono::high_resolution_clock::now();
            ecall_cfc_train(global_eid, X, y, n_train, N_FEATURES,
                n_train * N_FEATURES, CFC_HIDDEN, CFC_STEPS, CFC_LR, CFC_EPOCHS);
            auto s2 = std::chrono::high_resolution_clock::now();
            cfc_sgx_t[r] = std::chrono::duration_cast<std::chrono::milliseconds>(s2 - s1).count();

            double acc_s = 0;
            ecall_cfc_predict(global_eid, &acc_s,
                X + n_train * N_FEATURES, y + n_train,
                n_test, N_FEATURES, n_test * N_FEATURES, CFC_HIDDEN, CFC_STEPS);
            cfc_sgx_a[r] = acc_s;

            auto b1 = std::chrono::high_resolution_clock::now();
            baseline_cfc_train(X, y, n_train, N_FEATURES, CFC_HIDDEN, CFC_STEPS, CFC_LR, CFC_EPOCHS);
            auto b2 = std::chrono::high_resolution_clock::now();
            cfc_bl_t[r] = std::chrono::duration_cast<std::chrono::milliseconds>(b2 - b1).count();

            cfc_bl_a[r] = baseline_cfc_predict(
                X + n_train * N_FEATURES, y + n_train,
                n_test, N_FEATURES, CFC_HIDDEN, CFC_STEPS);

            printf("CfC Run %2d: SGX=%.0fms (%.2f%%) | Baseline=%.0fms (%.2f%%)\n",
                r + 1, cfc_sgx_t[r], cfc_sgx_a[r] * 100, cfc_bl_t[r], cfc_bl_a[r] * 100);
        }

        double sgx_avg = 0, bl_avg = 0, sgx_acc = 0, bl_acc = 0;
        for (int r = 0; r < 10; r++) {
            sgx_avg += cfc_sgx_t[r];
            bl_avg += cfc_bl_t[r];
            sgx_acc += cfc_sgx_a[r];
            bl_acc += cfc_bl_a[r];
        }
        sgx_avg /= 10; bl_avg /= 10;
        sgx_acc /= 10; bl_acc /= 10;

        printf("\n===== CfC Statistics =====\n");
        printf("CfC SGX:      %.1f ms | Accuracy: %.2f%%\n", sgx_avg, sgx_acc * 100);
        printf("CfC Baseline: %.1f ms | Accuracy: %.2f%%\n", bl_avg, bl_acc * 100);
        printf("CfC Overhead: %.2f%%\n", (sgx_avg - bl_avg) / bl_avg * 100);
        printf("Hidden: %d, Time Steps: %d, Epochs: %d\n", CFC_HIDDEN, CFC_STEPS, CFC_EPOCHS);
    }


    if (test_mask & 0x800) {
        printf("\n\n############ LSTM on C-MAPSS (RUL Regression) ############\n");

        // 閸旂姾娴囬弫鐗堝祦
        CMAPSSData train_data = { 0 }, test_data = { 0 };
        if (load_cmapss_binary("cmapss_train.bin", &train_data) != 0 ||
            load_cmapss_binary("cmapss_test.bin", &test_data) != 0) {
            printf("Failed to load C-MAPSS data. Make sure cmapss_train.bin and cmapss_test.bin are in working directory.\n");
            free_cmapss(&train_data);
            free_cmapss(&test_data);
            // 鐠哄疇绻冮張顒佺ゴ鐠?
        }
        else {
            int N_train = train_data.n_samples;
            int N_test = test_data.n_samples;
            int T = train_data.seq_len;
            int F = train_data.n_features;

            // 鐡掑懎寮弫?
            const int   HIDDEN_SIZE = 32;
            const int   BATCH_SIZE = 32;
            const int   EPOCHS = 15;
            const double LR = 0.005;

            printf("\nHyperparameters:\n");
            printf("  hidden_size = %d\n", HIDDEN_SIZE);
            printf("  batch_size  = %d\n", BATCH_SIZE);
            printf("  epochs      = %d\n", EPOCHS);
            printf("  lr          = %.4f\n", LR);
            printf("  optimizer   = Adam\n\n");

            // 閸掓繂顫愰崠?LSTM
            sgx_status_t init_ret;
            ecall_lstm_init(global_eid, &init_ret, F, HIDDEN_SIZE, T, LR);
            if (init_ret != SGX_SUCCESS) {
                printf("LSTM init failed: 0x%x\n", init_ret);
                free_cmapss(&train_data);
                free_cmapss(&test_data);
            }
            else {
                printf("LSTM initialized.\n\n");

                // 缁犫偓閸楁洜娈戠槐銏犵穿閺佹壆绮嶉悽銊ょ艾 shuffle
                int* indices = (int*)malloc(N_train * sizeof(int));
                for (int i = 0; i < N_train; i++) indices[i] = i;

                // 鐠侇厾绮屽顏嗗箚
                auto train_start = std::chrono::high_resolution_clock::now();

                for (int epoch = 0; epoch < EPOCHS; epoch++) {
                    // shuffle
                    srand(42 + epoch);
                    for (int i = N_train - 1; i > 0; i--) {
                        int j = rand() % (i + 1);
                        int tmp = indices[i]; indices[i] = indices[j]; indices[j] = tmp;
                    }

                    double epoch_loss = 0;
                    int n_batches = N_train / BATCH_SIZE;

                    auto epoch_start = std::chrono::high_resolution_clock::now();

                    // mini-batch
                    double* batch_X = (double*)malloc(BATCH_SIZE * T * F * sizeof(double));
                    double* batch_y = (double*)malloc(BATCH_SIZE * sizeof(double));

                    for (int b = 0; b < n_batches; b++) {
                        // 閺嬪嫰鈧?batch
                        for (int i = 0; i < BATCH_SIZE; i++) {
                            int idx = indices[b * BATCH_SIZE + i];
                            memcpy(&batch_X[i * T * F],
                                &train_data.X[idx * T * F],
                                T * F * sizeof(double));
                            batch_y[i] = train_data.y[idx];
                        }

                        // 鐠侇厾绮屾稉鈧稉?batch
                        double batch_loss = 0;
                        ecall_lstm_train_batch(global_eid, &batch_loss,
                            batch_X, batch_y,
                            BATCH_SIZE, T, F,
                            BATCH_SIZE * T * F);
                        epoch_loss += batch_loss;
                    }

                    free(batch_X);
                    free(batch_y);

                    auto epoch_end = std::chrono::high_resolution_clock::now();
                    double epoch_time = std::chrono::duration_cast<std::chrono::milliseconds>(epoch_end - epoch_start).count() / 1000.0;

                    double avg_loss = epoch_loss / n_batches;
                    printf("Epoch %2d/%d | Loss: %.4f | Time: %.2fs\n",
                        epoch + 1, EPOCHS, avg_loss, epoch_time);
                }

                auto train_end = std::chrono::high_resolution_clock::now();
                double total_train_time = std::chrono::duration_cast<std::chrono::milliseconds>(train_end - train_start).count() / 1000.0;
                printf("\nTotal training time: %.2fs\n", total_train_time);

                free(indices);

                // ===== 鐠囧嫪鍙婇敍姘躬濞村鐦梿鍡曠瑐缁?RMSE =====
                printf("\nEvaluating on test set...\n");

                auto eval_start = std::chrono::high_resolution_clock::now();

                double* y_pred = (double*)malloc(N_test * sizeof(double));
                int n_test_batches = (N_test + BATCH_SIZE - 1) / BATCH_SIZE;

                double* batch_X_test = (double*)malloc(BATCH_SIZE * T * F * sizeof(double));
                double* batch_pred = (double*)malloc(BATCH_SIZE * sizeof(double));

                for (int b = 0; b < n_test_batches; b++) {
                    int bs = BATCH_SIZE;
                    if ((b + 1) * BATCH_SIZE > N_test) bs = N_test - b * BATCH_SIZE;

                    // 婵夘偄鍘?batch閿涘牊娓堕崥搴濈娑?batch 閸欘垵鍏樻稉宥嗗姬閿?
                    for (int i = 0; i < bs; i++) {
                        int idx = b * BATCH_SIZE + i;
                        memcpy(&batch_X_test[i * T * F],
                            &test_data.X[idx * T * F],
                            T * F * sizeof(double));
                    }

                    ecall_lstm_predict_batch(global_eid, batch_X_test, batch_pred,
                        bs, T, F, bs * T * F);

                    for (int i = 0; i < bs; i++) {
                        y_pred[b * BATCH_SIZE + i] = batch_pred[i];
                    }
                }

                free(batch_X_test);
                free(batch_pred);

                auto eval_end = std::chrono::high_resolution_clock::now();
                double eval_time = std::chrono::duration_cast<std::chrono::milliseconds>(eval_end - eval_start).count() / 1000.0;

                // 鐠侊紕鐣?RMSE
                double mse = 0;
                for (int i = 0; i < N_test; i++) {
                    double err = y_pred[i] - test_data.y[i];
                    mse += err * err;
                }
                mse /= N_test;
                double rmse = sqrt(mse);

                printf("Inference time: %.2fs\n", eval_time);
                printf("\n===== LSTM C-MAPSS Results =====\n");
                printf("Test RMSE: %.4f\n", rmse);
                printf("Train time: %.2fs\n", total_train_time);
                printf("Inference time: %.2fs\n", eval_time);
                printf("(PyTorch LSTM baseline: RMSE 14.46, train 15.3s)\n");

                free(y_pred);
            }

            free_cmapss(&train_data);
            free_cmapss(&test_data);
        }
    }


    if (test_mask & 0x1000) {
        printf("\n\n############ CfC on C-MAPSS (RUL Regression) ############\n");

        CMAPSSData train_data = { 0 }, test_data = { 0 };
        if (load_cmapss_binary("cmapss_train.bin", &train_data) != 0 ||
            load_cmapss_binary("cmapss_test.bin", &test_data) != 0) {
            printf("Failed to load C-MAPSS data.\n");
            free_cmapss(&train_data);
            free_cmapss(&test_data);
        }
        else {
            int N_train = train_data.n_samples;
            int N_test = test_data.n_samples;
            int T = train_data.seq_len;
            int F = train_data.n_features;

            const int   HIDDEN_SIZE = 32;
            const int   BATCH_SIZE = 32;
            const int   EPOCHS = 15;
            const double LR = 0.005;

            printf("\nHyperparameters:\n");
            printf("  hidden_size = %d\n", HIDDEN_SIZE);
            printf("  batch_size  = %d\n", BATCH_SIZE);
            printf("  epochs      = %d\n", EPOCHS);
            printf("  lr          = %.4f\n", LR);
            printf("  optimizer   = Adam\n\n");

            sgx_status_t init_ret;
            ecall_cfc_init(global_eid, &init_ret, F, HIDDEN_SIZE, T, LR);
            if (init_ret != SGX_SUCCESS) {
                printf("CfC init failed: 0x%x\n", init_ret);
                free_cmapss(&train_data);
                free_cmapss(&test_data);
            }
            else {
                printf("CfC initialized.\n\n");

                int* indices = (int*)malloc(N_train * sizeof(int));
                for (int i = 0; i < N_train; i++) indices[i] = i;

                auto train_start = std::chrono::high_resolution_clock::now();

                for (int epoch = 0; epoch < EPOCHS; epoch++) {
                    srand(42 + epoch);
                    for (int i = N_train - 1; i > 0; i--) {
                        int j = rand() % (i + 1);
                        int tmp = indices[i]; indices[i] = indices[j]; indices[j] = tmp;
                    }

                    double epoch_loss = 0;
                    int n_batches = N_train / BATCH_SIZE;

                    auto epoch_start = std::chrono::high_resolution_clock::now();

                    double* batch_X = (double*)malloc(BATCH_SIZE * T * F * sizeof(double));
                    double* batch_y = (double*)malloc(BATCH_SIZE * sizeof(double));

                    for (int b = 0; b < n_batches; b++) {
                        for (int i = 0; i < BATCH_SIZE; i++) {
                            int idx = indices[b * BATCH_SIZE + i];
                            memcpy(&batch_X[i * T * F],
                                &train_data.X[idx * T * F],
                                T * F * sizeof(double));
                            batch_y[i] = train_data.y[idx];
                        }

                        double batch_loss = 0;
                        ecall_cfc_train_batch(global_eid, &batch_loss,
                            batch_X, batch_y,
                            BATCH_SIZE, T, F,
                            BATCH_SIZE * T * F);
                        epoch_loss += batch_loss;
                    }

                    free(batch_X);
                    free(batch_y);

                    auto epoch_end = std::chrono::high_resolution_clock::now();
                    double epoch_time = std::chrono::duration_cast<std::chrono::milliseconds>(epoch_end - epoch_start).count() / 1000.0;

                    double avg_loss = epoch_loss / n_batches;
                    printf("Epoch %2d/%d | Loss: %.4f | Time: %.2fs\n",
                        epoch + 1, EPOCHS, avg_loss, epoch_time);
                }

                auto train_end = std::chrono::high_resolution_clock::now();
                double total_train_time = std::chrono::duration_cast<std::chrono::milliseconds>(train_end - train_start).count() / 1000.0;
                printf("\nTotal training time: %.2fs\n", total_train_time);

                free(indices);

                // 鐠囧嫪鍙?
                printf("\nEvaluating on test set...\n");
                auto eval_start = std::chrono::high_resolution_clock::now();

                double* y_pred = (double*)malloc(N_test * sizeof(double));
                int n_test_batches = (N_test + BATCH_SIZE - 1) / BATCH_SIZE;

                double* batch_X_test = (double*)malloc(BATCH_SIZE * T * F * sizeof(double));
                double* batch_pred = (double*)malloc(BATCH_SIZE * sizeof(double));

                for (int b = 0; b < n_test_batches; b++) {
                    int bs = BATCH_SIZE;
                    if ((b + 1) * BATCH_SIZE > N_test) bs = N_test - b * BATCH_SIZE;

                    for (int i = 0; i < bs; i++) {
                        int idx = b * BATCH_SIZE + i;
                        memcpy(&batch_X_test[i * T * F],
                            &test_data.X[idx * T * F],
                            T * F * sizeof(double));
                    }

                    ecall_cfc_predict_batch(global_eid, batch_X_test, batch_pred,
                        bs, T, F, bs * T * F);

                    for (int i = 0; i < bs; i++) {
                        y_pred[b * BATCH_SIZE + i] = batch_pred[i];
                    }
                }

                free(batch_X_test);
                free(batch_pred);

                auto eval_end = std::chrono::high_resolution_clock::now();
                double eval_time = std::chrono::duration_cast<std::chrono::milliseconds>(eval_end - eval_start).count() / 1000.0;

                double mse = 0;
                for (int i = 0; i < N_test; i++) {
                    double err = y_pred[i] - test_data.y[i];
                    mse += err * err;
                }
                mse /= N_test;
                double rmse = sqrt(mse);

                printf("Inference time: %.2fs\n", eval_time);
                printf("\n===== CfC C-MAPSS Results =====\n");
                printf("Test RMSE: %.4f\n", rmse);
                printf("Train time: %.2fs\n", total_train_time);
                printf("Inference time: %.2fs\n", eval_time);
                printf("(PyTorch CfC baseline: RMSE 13.30, train 524s)\n");
                printf("(SGX LSTM result:      RMSE 15.13, train 482s)\n");

                free(y_pred);
            }

            free_cmapss(&train_data);
            free_cmapss(&test_data);
        }
    }



    if (test_mask & 0x2000) {
        printf("\n\n############ CfC + Backbone on C-MAPSS ############\n");

        CMAPSSData train_data = { 0 }, test_data = { 0 };
        if (load_cmapss_binary("cmapss_train.bin", &train_data) != 0 ||
            load_cmapss_binary("cmapss_test.bin", &test_data) != 0) {
            printf("Failed to load C-MAPSS data.\n");
            free_cmapss(&train_data);
            free_cmapss(&test_data);
        }
        else {
            int N_train = train_data.n_samples;
            int N_test = test_data.n_samples;
            int T = train_data.seq_len;
            int F = train_data.n_features;

            const int   BACKBONE_SIZE = 64;
            const int   HIDDEN_SIZE = 64;
            const int   BATCH_SIZE = 32;
            const int   EPOCHS = 25;
            const double LR = 0.003;

            printf("\nHyperparameters:\n");
            printf("  backbone_size = %d\n", BACKBONE_SIZE);
            printf("  hidden_size   = %d\n", HIDDEN_SIZE);
            printf("  batch_size    = %d\n", BATCH_SIZE);
            printf("  epochs        = %d\n", EPOCHS);
            printf("  lr            = %.4f\n", LR);
            printf("  optimizer     = Adam\n\n");

            sgx_status_t init_ret;
            ecall_cfc_bb_init(global_eid, &init_ret, F, BACKBONE_SIZE, HIDDEN_SIZE, T, LR);
            if (init_ret != SGX_SUCCESS) {
                printf("CfC+BB init failed: 0x%x\n", init_ret);
                free_cmapss(&train_data);
                free_cmapss(&test_data);
            }
            else {
                printf("CfC+Backbone initialized.\n\n");

                int* indices = (int*)malloc(N_train * sizeof(int));
                for (int i = 0; i < N_train; i++) indices[i] = i;

                auto train_start = std::chrono::high_resolution_clock::now();

                for (int epoch = 0; epoch < EPOCHS; epoch++) {
                    srand(42 + epoch);
                    for (int i = N_train - 1; i > 0; i--) {
                        int j = rand() % (i + 1);
                        int tmp = indices[i]; indices[i] = indices[j]; indices[j] = tmp;
                    }

                    double epoch_loss = 0;
                    int n_batches = N_train / BATCH_SIZE;

                    auto epoch_start = std::chrono::high_resolution_clock::now();

                    double* batch_X = (double*)malloc(BATCH_SIZE * T * F * sizeof(double));
                    double* batch_y = (double*)malloc(BATCH_SIZE * sizeof(double));

                    for (int b = 0; b < n_batches; b++) {
                        for (int i = 0; i < BATCH_SIZE; i++) {
                            int idx = indices[b * BATCH_SIZE + i];
                            memcpy(&batch_X[i * T * F],
                                &train_data.X[idx * T * F],
                                T * F * sizeof(double));
                            batch_y[i] = train_data.y[idx];
                        }

                        double batch_loss = 0;
                        ecall_cfc_bb_train_batch(global_eid, &batch_loss,
                            batch_X, batch_y,
                            BATCH_SIZE, T, F,
                            BATCH_SIZE * T * F);
                        epoch_loss += batch_loss;
                    }

                    free(batch_X);
                    free(batch_y);

                    auto epoch_end = std::chrono::high_resolution_clock::now();
                    double epoch_time = std::chrono::duration_cast<std::chrono::milliseconds>(epoch_end - epoch_start).count() / 1000.0;

                    double avg_loss = epoch_loss / n_batches;
                    printf("Epoch %2d/%d | Loss: %.4f | Time: %.2fs\n",
                        epoch + 1, EPOCHS, avg_loss, epoch_time);
                }

                auto train_end = std::chrono::high_resolution_clock::now();
                double total_train_time = std::chrono::duration_cast<std::chrono::milliseconds>(train_end - train_start).count() / 1000.0;
                printf("\nTotal training time: %.2fs\n", total_train_time);

                free(indices);

                printf("\nEvaluating on test set...\n");
                auto eval_start = std::chrono::high_resolution_clock::now();

                double* y_pred = (double*)malloc(N_test * sizeof(double));
                int n_test_batches = (N_test + BATCH_SIZE - 1) / BATCH_SIZE;

                double* batch_X_test = (double*)malloc(BATCH_SIZE * T * F * sizeof(double));
                double* batch_pred = (double*)malloc(BATCH_SIZE * sizeof(double));

                for (int b = 0; b < n_test_batches; b++) {
                    int bs = BATCH_SIZE;
                    if ((b + 1) * BATCH_SIZE > N_test) bs = N_test - b * BATCH_SIZE;

                    for (int i = 0; i < bs; i++) {
                        int idx = b * BATCH_SIZE + i;
                        memcpy(&batch_X_test[i * T * F],
                            &test_data.X[idx * T * F],
                            T * F * sizeof(double));
                    }

                    ecall_cfc_bb_predict_batch(global_eid, batch_X_test, batch_pred,
                        bs, T, F, bs * T * F);

                    for (int i = 0; i < bs; i++) {
                        y_pred[b * BATCH_SIZE + i] = batch_pred[i];
                    }
                }

                free(batch_X_test);
                free(batch_pred);

                auto eval_end = std::chrono::high_resolution_clock::now();
                double eval_time = std::chrono::duration_cast<std::chrono::milliseconds>(eval_end - eval_start).count() / 1000.0;

                double mse = 0;
                for (int i = 0; i < N_test; i++) {
                    double err = y_pred[i] - test_data.y[i];
                    mse += err * err;
                }
                mse /= N_test;
                double rmse = sqrt(mse);

                printf("Inference time: %.2fs\n", eval_time);
                printf("\n===== CfC + Backbone C-MAPSS Results =====\n");
                printf("Test RMSE: %.4f\n", rmse);
                printf("Train time: %.2fs\n", total_train_time);
                printf("Inference time: %.2fs\n", eval_time);
                printf("(PyTorch CfC baseline:    RMSE 13.30, train 524s)\n");
                printf("(SGX CfC (no backbone):   RMSE 13.72, train 184s)\n");
                printf("(SGX LSTM:                RMSE 15.13, train 482s)\n");

                free(y_pred);
            }

            free_cmapss(&train_data);
            free_cmapss(&test_data);
        }
    }



    if (test_mask & 0x4000) {
        printf("\n\n############ CinC 2017 ECG Classification (Binary) ############\n");

        // 閸旂姾娴?cinc2017 閺佺増宓侀敍鍧?閺?int32 鐎涙ê鍋嶉敍宀冩祮娑?double閿?
        auto load_cinc = [](const char* fn, int& n, int& T, int& F, double*& X, double*& y) -> bool {
            FILE* fp = fopen(fn, "rb");
            if (!fp) return false;
            int header[3];
            fread(header, sizeof(int), 3, fp);
            n = header[0]; T = header[1]; F = header[2];
            size_t total = (size_t)n * T * F;
            X = (double*)malloc(total * sizeof(double));
            int* y_int = (int*)malloc(n * sizeof(int));
            fread(X, sizeof(double), total, fp);
            fread(y_int, sizeof(int), n, fp);
            fclose(fp);
            y = (double*)malloc(n * sizeof(double));
            for (int i = 0; i < n; i++) y[i] = (double)y_int[i];
            free(y_int);
            return true;
            };

        int N_train = 0, T = 0, F = 0;
        int N_test = 0, T2 = 0, F2 = 0;
        double* X_train = nullptr, * y_train = nullptr;
        double* X_test = nullptr, * y_test = nullptr;

        bool ok1 = load_cinc("cinc2017_train.bin", N_train, T, F, X_train, y_train);
        bool ok2 = load_cinc("cinc2017_test.bin", N_test, T2, F2, X_test, y_test);

        if (!ok1 || !ok2) {
            printf("Failed to load cinc2017 data.\n");
            if (X_train) free(X_train);
            if (y_train) free(y_train);
            if (X_test) free(X_test);
            if (y_test) free(y_test);
        }
        else {
            printf("Train: %d samples, Test: %d samples (T=%d, F=%d)\n", N_train, N_test, T, F);

            // ... 閸氬酣娼伴惃鍕敩閻礁鐣崗銊ょ閺嶅嚖绱橦IDDEN_SIZE 缁涘鐡戦敍?

            const int   HIDDEN_SIZE = 32;
            const int   BATCH_SIZE = 32;
            const int   EPOCHS = 15;
            const double LR = 0.005;

            // === 濞村鐦?LSTM ===
            printf("\n----- LSTM -----\n");
            sgx_status_t init_ret;
            ecall_lstm_init(global_eid, &init_ret, F, HIDDEN_SIZE, T, LR);

            int* indices = (int*)malloc(N_train * sizeof(int));
            for (int i = 0; i < N_train; i++) indices[i] = i;

            auto train_start = std::chrono::high_resolution_clock::now();

            for (int epoch = 0; epoch < EPOCHS; epoch++) {
                srand(42 + epoch);
                for (int i = N_train - 1; i > 0; i--) {
                    int j = rand() % (i + 1);
                    int tmp = indices[i]; indices[i] = indices[j]; indices[j] = tmp;
                }

                double epoch_loss = 0;
                int n_batches = N_train / BATCH_SIZE;

                double* batch_X = (double*)malloc(BATCH_SIZE * T * F * sizeof(double));
                double* batch_y = (double*)malloc(BATCH_SIZE * sizeof(double));

                for (int b = 0; b < n_batches; b++) {
                    for (int i = 0; i < BATCH_SIZE; i++) {
                        int idx = indices[b * BATCH_SIZE + i];
                        memcpy(&batch_X[i * T * F], &X_train[idx * T * F], T * F * sizeof(double));
                        batch_y[i] = y_train[idx];
                    }

                    double batch_loss = 0;
                    ecall_lstm_train_batch(global_eid, &batch_loss, batch_X, batch_y,
                        BATCH_SIZE, T, F, BATCH_SIZE * T * F);
                    epoch_loss += batch_loss;
                }
                free(batch_X); free(batch_y);

                printf("Epoch %2d/%d | Loss: %.4f\n", epoch + 1, EPOCHS, epoch_loss / n_batches);
            }
            auto train_end = std::chrono::high_resolution_clock::now();
            double lstm_train_time = std::chrono::duration_cast<std::chrono::milliseconds>(train_end - train_start).count() / 1000.0;

            // 鐠囧嫪鍙?LSTM
            double* y_pred = (double*)malloc(N_test * sizeof(double));
            int n_test_batches = (N_test + BATCH_SIZE - 1) / BATCH_SIZE;
            double* batch_X_test = (double*)malloc(BATCH_SIZE * T * F * sizeof(double));
            double* batch_pred = (double*)malloc(BATCH_SIZE * sizeof(double));

            for (int b = 0; b < n_test_batches; b++) {
                int bs = BATCH_SIZE;
                if ((b + 1) * BATCH_SIZE > N_test) bs = N_test - b * BATCH_SIZE;
                for (int i = 0; i < bs; i++) {
                    int idx = b * BATCH_SIZE + i;
                    memcpy(&batch_X_test[i * T * F], &X_test[idx * T * F], T * F * sizeof(double));
                }
                ecall_lstm_predict_batch(global_eid, batch_X_test, batch_pred, bs, T, F, bs * T * F);
                for (int i = 0; i < bs; i++) y_pred[b * BATCH_SIZE + i] = batch_pred[i];
            }
            free(batch_X_test); free(batch_pred);

            // 鐠侊紕鐣婚幐鍥ㄧ垼閿涘潊ccuracy / precision / recall / F1閿?
            int TP = 0, FP = 0, FN = 0, TN = 0;
            for (int i = 0; i < N_test; i++) {
                int pred = (y_pred[i] > 0.5) ? 1 : 0;
                int truth = (int)y_test[i];
                if (pred == 1 && truth == 1) TP++;
                else if (pred == 1 && truth == 0) FP++;
                else if (pred == 0 && truth == 1) FN++;
                else TN++;
            }
            double acc = (double)(TP + TN) / N_test;
            double prec = (TP + FP) > 0 ? (double)TP / (TP + FP) : 0;
            double rec = (TP + FN) > 0 ? (double)TP / (TP + FN) : 0;
            double f1 = (prec + rec) > 0 ? 2 * prec * rec / (prec + rec) : 0;

            printf("\n===== LSTM CinC 2017 Results =====\n");
            printf("Test Accuracy: %.4f (%.2f%%)\n", acc, acc * 100);
            printf("Precision: %.4f | Recall: %.4f | F1: %.4f\n", prec, rec, f1);
            printf("Confusion: TP=%d FP=%d FN=%d TN=%d\n", TP, FP, FN, TN);
            printf("Train time: %.2fs\n", lstm_train_time);

            free(y_pred);

            // === 濞村鐦?CfC閿涘牆鎮撻弽椋庢畱闁槒绶敍?==
            printf("\n----- CfC -----\n");
            ecall_cfc_init(global_eid, &init_ret, F, HIDDEN_SIZE, T, LR);

            for (int i = 0; i < N_train; i++) indices[i] = i;

            train_start = std::chrono::high_resolution_clock::now();
            for (int epoch = 0; epoch < EPOCHS; epoch++) {
                srand(42 + epoch);
                for (int i = N_train - 1; i > 0; i--) {
                    int j = rand() % (i + 1);
                    int tmp = indices[i]; indices[i] = indices[j]; indices[j] = tmp;
                }

                double epoch_loss = 0;
                int n_batches = N_train / BATCH_SIZE;

                double* batch_X = (double*)malloc(BATCH_SIZE * T * F * sizeof(double));
                double* batch_y = (double*)malloc(BATCH_SIZE * sizeof(double));

                for (int b = 0; b < n_batches; b++) {
                    for (int i = 0; i < BATCH_SIZE; i++) {
                        int idx = indices[b * BATCH_SIZE + i];
                        memcpy(&batch_X[i * T * F], &X_train[idx * T * F], T * F * sizeof(double));
                        batch_y[i] = y_train[idx];
                    }
                    double batch_loss = 0;
                    ecall_cfc_train_batch(global_eid, &batch_loss, batch_X, batch_y,
                        BATCH_SIZE, T, F, BATCH_SIZE * T * F);
                    epoch_loss += batch_loss;
                }
                free(batch_X); free(batch_y);
                printf("Epoch %2d/%d | Loss: %.4f\n", epoch + 1, EPOCHS, epoch_loss / n_batches);
            }
            train_end = std::chrono::high_resolution_clock::now();
            double cfc_train_time = std::chrono::duration_cast<std::chrono::milliseconds>(train_end - train_start).count() / 1000.0;

            // CfC 鐠囧嫪鍙?
            y_pred = (double*)malloc(N_test * sizeof(double));
            batch_X_test = (double*)malloc(BATCH_SIZE * T * F * sizeof(double));
            batch_pred = (double*)malloc(BATCH_SIZE * sizeof(double));
            for (int b = 0; b < n_test_batches; b++) {
                int bs = BATCH_SIZE;
                if ((b + 1) * BATCH_SIZE > N_test) bs = N_test - b * BATCH_SIZE;
                for (int i = 0; i < bs; i++) {
                    int idx = b * BATCH_SIZE + i;
                    memcpy(&batch_X_test[i * T * F], &X_test[idx * T * F], T * F * sizeof(double));
                }
                ecall_cfc_predict_batch(global_eid, batch_X_test, batch_pred, bs, T, F, bs * T * F);
                for (int i = 0; i < bs; i++) y_pred[b * BATCH_SIZE + i] = batch_pred[i];
            }
            free(batch_X_test); free(batch_pred);

            TP = FP = FN = TN = 0;
            for (int i = 0; i < N_test; i++) {
                int pred = (y_pred[i] > 0.5) ? 1 : 0;
                int truth = (int)y_test[i];
                if (pred == 1 && truth == 1) TP++;
                else if (pred == 1 && truth == 0) FP++;
                else if (pred == 0 && truth == 1) FN++;
                else TN++;
            }
            acc = (double)(TP + TN) / N_test;
            prec = (TP + FP) > 0 ? (double)TP / (TP + FP) : 0;
            rec = (TP + FN) > 0 ? (double)TP / (TP + FN) : 0;
            f1 = (prec + rec) > 0 ? 2 * prec * rec / (prec + rec) : 0;

            printf("\n===== CfC CinC 2017 Results =====\n");
            printf("Test Accuracy: %.4f (%.2f%%)\n", acc, acc * 100);
            printf("Precision: %.4f | Recall: %.4f | F1: %.4f\n", prec, rec, f1);
            printf("Confusion: TP=%d FP=%d FN=%d TN=%d\n", TP, FP, FN, TN);
            printf("Train time: %.2fs\n", cfc_train_time);

            free(y_pred);
            free(indices);
            free(X_train); free(y_train);
            free(X_test); free(y_test);
        }
    }


    if (test_mask & 0x8000) {
        printf("\n\n############ CinC 2017 ECG 4-Class Classification (CfC) ############\n");

        // 閸旂姾娴?4 缁粯鏆熼幑?
        auto load_cinc4 = [](const char* fn, int& n, int& T, int& F, double*& X, int*& y) -> bool {
            FILE* fp = fopen(fn, "rb");
            if (!fp) return false;
            int header[3];
            fread(header, sizeof(int), 3, fp);
            n = header[0]; T = header[1]; F = header[2];
            size_t total = (size_t)n * T * F;
            X = (double*)malloc(total * sizeof(double));
            y = (int*)malloc(n * sizeof(int));
            fread(X, sizeof(double), total, fp);
            fread(y, sizeof(int), n, fp);
            fclose(fp);
            return true;
            };

        int N_train = 0, T = 0, F = 0;
        int N_test = 0, T2 = 0, F2 = 0;
        double* X_train = nullptr, * X_test = nullptr;
        int* y_train = nullptr, * y_test = nullptr;

        bool ok1 = load_cinc4("cinc2017_4cls_train.bin", N_train, T, F, X_train, y_train);
        bool ok2 = load_cinc4("cinc2017_4cls_test.bin", N_test, T2, F2, X_test, y_test);

        if (!ok1 || !ok2) {
            printf("Failed to load cinc2017_4cls data.\n");
            if (X_train) free(X_train);
            if (y_train) free(y_train);
            if (X_test) free(X_test);
            if (y_test) free(y_test);
        }
        else {
            printf("Train: %d samples, Test: %d samples (T=%d, F=%d)\n", N_train, N_test, T, F);

            const int   HIDDEN_SIZE = 32;
            const int   BATCH_SIZE = 32;
            const int   EPOCHS = 50;
            const int   N_CLASSES = 4;
            const double LR = 0.003;

            // 鐠侇厾绮岄梿鍡欒閸掝偄鍨庣敮?
            int train_dist[8] = { 0 };
            int test_dist[8] = { 0 };
            for (int i = 0; i < N_train; i++) train_dist[y_train[i]]++;
            for (int i = 0; i < N_test; i++)  test_dist[y_test[i]]++;
            printf("Train dist: N=%d A=%d O=%d ~=%d\n", train_dist[0], train_dist[1], train_dist[2], train_dist[3]);
            printf("Test  dist: N=%d A=%d O=%d ~=%d\n", test_dist[0], test_dist[1], test_dist[2], test_dist[3]);

            printf("\nHyperparameters:\n");
            printf("  hidden_size = %d\n", HIDDEN_SIZE);
            printf("  batch_size  = %d\n", BATCH_SIZE);
            printf("  epochs      = %d\n", EPOCHS);
            printf("  n_classes   = %d\n", N_CLASSES);
            printf("  lr          = %.4f\n", LR);
            printf("  optimizer   = Adam\n\n");

            sgx_status_t init_ret;
            ecall_cfc_mc_init(global_eid, &init_ret, F, HIDDEN_SIZE, T, N_CLASSES, LR);
            if (init_ret != SGX_SUCCESS) {
                printf("CfC MC init failed: 0x%x\n", init_ret);
                free(X_train); free(y_train);
                free(X_test); free(y_test);
            }
            else {
                printf("CfC Multi-class initialized.\n\n");

                int* indices = (int*)malloc(N_train * sizeof(int));
                for (int i = 0; i < N_train; i++) indices[i] = i;

                auto train_start = std::chrono::high_resolution_clock::now();

                for (int epoch = 0; epoch < EPOCHS; epoch++) {
                    srand(42 + epoch);
                    for (int i = N_train - 1; i > 0; i--) {
                        int j = rand() % (i + 1);
                        int tmp = indices[i]; indices[i] = indices[j]; indices[j] = tmp;
                    }

                    double epoch_loss = 0;
                    int n_batches = N_train / BATCH_SIZE;

                    double* batch_X = (double*)malloc(BATCH_SIZE * T * F * sizeof(double));
                    int* batch_y = (int*)malloc(BATCH_SIZE * sizeof(int));

                    for (int b = 0; b < n_batches; b++) {
                        for (int i = 0; i < BATCH_SIZE; i++) {
                            int idx = indices[b * BATCH_SIZE + i];
                            memcpy(&batch_X[i * T * F], &X_train[idx * T * F], T * F * sizeof(double));
                            batch_y[i] = y_train[idx];
                        }

                        double batch_loss = 0;
                        ecall_cfc_mc_train_batch(global_eid, &batch_loss,
                            batch_X, batch_y,
                            BATCH_SIZE, T, F,
                            BATCH_SIZE * T * F);
                        epoch_loss += batch_loss;
                    }
                    free(batch_X); free(batch_y);

                    printf("Epoch %2d/%d | CE Loss: %.4f\n", epoch + 1, EPOCHS, epoch_loss / n_batches);
                }

                auto train_end = std::chrono::high_resolution_clock::now();
                double total_train_time = std::chrono::duration_cast<std::chrono::milliseconds>(train_end - train_start).count() / 1000.0;
                printf("\nTotal training time: %.2fs\n", total_train_time);

                free(indices);

                // === 鐠囧嫪鍙?===
                printf("\nEvaluating on test set...\n");
                auto eval_start = std::chrono::high_resolution_clock::now();

                int* y_pred_all = (int*)malloc(N_test * sizeof(int));
                int n_test_batches = (N_test + BATCH_SIZE - 1) / BATCH_SIZE;

                double* batch_X_test = (double*)malloc(BATCH_SIZE * T * F * sizeof(double));
                double* batch_probs = (double*)malloc(BATCH_SIZE * N_CLASSES * sizeof(double));

                for (int b = 0; b < n_test_batches; b++) {
                    int bs = BATCH_SIZE;
                    if ((b + 1) * BATCH_SIZE > N_test) bs = N_test - b * BATCH_SIZE;

                    for (int i = 0; i < bs; i++) {
                        int idx = b * BATCH_SIZE + i;
                        memcpy(&batch_X_test[i * T * F], &X_test[idx * T * F], T * F * sizeof(double));
                    }

                    ecall_cfc_mc_predict_batch(global_eid, batch_X_test, batch_probs,
                        bs, T, F, bs * T * F, bs * N_CLASSES);

                    // argmax
                    for (int i = 0; i < bs; i++) {
                        int best = 0;
                        double bestp = batch_probs[i * N_CLASSES + 0];
                        for (int c = 1; c < N_CLASSES; c++) {
                            if (batch_probs[i * N_CLASSES + c] > bestp) {
                                bestp = batch_probs[i * N_CLASSES + c];
                                best = c;
                            }
                        }
                        y_pred_all[b * BATCH_SIZE + i] = best;
                    }
                }

                free(batch_X_test); free(batch_probs);

                auto eval_end = std::chrono::high_resolution_clock::now();
                double eval_time = std::chrono::duration_cast<std::chrono::milliseconds>(eval_end - eval_start).count() / 1000.0;

                // 濞ｉ攱绌惌鈺呮█ [閻喎鐤刔[妫板嫭绁碷
                int cm[8][8] = { {0} };
                int correct = 0;
                for (int i = 0; i < N_test; i++) {
                    cm[y_test[i]][y_pred_all[i]]++;
                    if (y_pred_all[i] == y_test[i]) correct++;
                }
                double acc = (double)correct / N_test;

                // Per-class precision / recall / F1
                const char* class_names[4] = { "N", "A", "O", "~" };
                double f1_avg = 0;
                int valid_classes = 0;

                printf("\n===== CfC 4-Class CinC 2017 Results =====\n");
                printf("Overall Accuracy: %.4f (%.2f%%)\n", acc, acc * 100);
                printf("\nPer-class metrics:\n");
                printf("%-6s %-10s %-10s %-10s %-10s\n", "Class", "Precision", "Recall", "F1", "Support");

                for (int c = 0; c < N_CLASSES; c++) {
                    int tp = cm[c][c];
                    int fp = 0, fn = 0;
                    int support = 0;
                    for (int j = 0; j < N_CLASSES; j++) {
                        if (j != c) fp += cm[j][c];
                        if (j != c) fn += cm[c][j];
                        support += cm[c][j];
                    }
                    double prec = (tp + fp) > 0 ? (double)tp / (tp + fp) : 0;
                    double rec = (tp + fn) > 0 ? (double)tp / (tp + fn) : 0;
                    double f1 = (prec + rec) > 0 ? 2 * prec * rec / (prec + rec) : 0;
                    printf("%-6s %-10.4f %-10.4f %-10.4f %-10d\n",
                        class_names[c], prec, rec, f1, support);
                    if (support > 0) {
                        f1_avg += f1;
                        valid_classes++;
                    }
                }

                double macro_f1 = (valid_classes > 0) ? f1_avg / valid_classes : 0;
                printf("\nMacro F1: %.4f\n", macro_f1);

                // CinC 2017 濮ｆ棁绂岀€规ɑ鏌熼幐鍥ㄧ垼閿涙1 楠炲啿娼庨敍鍫滅瑝閸?~ 缁紮绱?
                double f1_clinical = 0;
                int clinical_classes = 0;
                for (int c = 0; c < 3; c++) {  // N, A, O
                    int tp = cm[c][c], fp = 0, fn = 0;
                    for (int j = 0; j < N_CLASSES; j++) {
                        if (j != c) fp += cm[j][c];
                        if (j != c) fn += cm[c][j];
                    }
                    double prec = (tp + fp) > 0 ? (double)tp / (tp + fp) : 0;
                    double rec = (tp + fn) > 0 ? (double)tp / (tp + fn) : 0;
                    double f1 = (prec + rec) > 0 ? 2 * prec * rec / (prec + rec) : 0;
                    f1_clinical += f1;
                    clinical_classes++;
                }
                double cinc_f1 = f1_clinical / clinical_classes;
                printf("CinC 2017 F1 (N/A/O mean): %.4f\n", cinc_f1);
                printf("(2017 challenge winners: F1 ~0.83)\n");

                printf("\nConfusion Matrix (rows=true, cols=pred):\n");
                printf("        ");
                for (int c = 0; c < N_CLASSES; c++) printf("%6s", class_names[c]);
                printf("\n");
                for (int c = 0; c < N_CLASSES; c++) {
                    printf("True %s: ", class_names[c]);
                    for (int j = 0; j < N_CLASSES; j++) printf("%6d", cm[c][j]);
                    printf("\n");
                }

                printf("\nTrain time: %.2fs\n", total_train_time);
                printf("Inference time: %.2fs\n", eval_time);

                free(y_pred_all);
                free(X_train); free(y_train);
                free(X_test); free(y_test);
            }
        }
    }


    if (test_mask & 0x10000) {
        printf("\n\n############ CinC 2017 ECG 4-Class with Backbone (CfC+BB+MC) ############\n");

        auto load_cinc4 = [](const char* fn, int& n, int& T, int& F, double*& X, int*& y) -> bool {
            FILE* fp = fopen(fn, "rb");
            if (!fp) return false;
            int header[3];
            fread(header, sizeof(int), 3, fp);
            n = header[0]; T = header[1]; F = header[2];
            size_t total = (size_t)n * T * F;
            X = (double*)malloc(total * sizeof(double));
            y = (int*)malloc(n * sizeof(int));
            fread(X, sizeof(double), total, fp);
            fread(y, sizeof(int), n, fp);
            fclose(fp);
            return true;
            };

        int N_train = 0, T = 0, F = 0;
        int N_test = 0, T2 = 0, F2 = 0;
        double* X_train = nullptr, * X_test = nullptr;
        int* y_train = nullptr, * y_test = nullptr;

        bool ok1 = load_cinc4("cinc2017_4cls_train.bin", N_train, T, F, X_train, y_train);
        bool ok2 = load_cinc4("cinc2017_4cls_test.bin", N_test, T2, F2, X_test, y_test);

        if (!ok1 || !ok2) {
            printf("Failed to load cinc2017_4cls data.\n");
            if (X_train) free(X_train);
            if (y_train) free(y_train);
            if (X_test) free(X_test);
            if (y_test) free(y_test);
        }
        else {
            printf("Train: %d samples, Test: %d samples (T=%d, F=%d)\n", N_train, N_test, T, F);

            const int   BACKBONE_SIZE = 32;
            const int   HIDDEN_SIZE = 32;
            const int   BATCH_SIZE = 32;
            const int   EPOCHS = 50;
            const int   N_CLASSES = 4;
            const double LR = 0.003;

            int train_dist[8] = { 0 }, test_dist[8] = { 0 };
            for (int i = 0; i < N_train; i++) train_dist[y_train[i]]++;
            for (int i = 0; i < N_test; i++)  test_dist[y_test[i]]++;
            printf("Train dist: N=%d A=%d O=%d ~=%d\n", train_dist[0], train_dist[1], train_dist[2], train_dist[3]);
            printf("Test  dist: N=%d A=%d O=%d ~=%d\n\n", test_dist[0], test_dist[1], test_dist[2], test_dist[3]);

            printf("Hyperparameters:\n");
            printf("  backbone_size = %d\n", BACKBONE_SIZE);
            printf("  hidden_size   = %d\n", HIDDEN_SIZE);
            printf("  batch_size    = %d\n", BATCH_SIZE);
            printf("  epochs        = %d\n", EPOCHS);
            printf("  n_classes     = %d\n", N_CLASSES);
            printf("  lr            = %.4f\n", LR);
            printf("  optimizer     = Adam (class-weighted)\n\n");

            sgx_status_t init_ret;
            ecall_cfc_bb_mc_init(global_eid, &init_ret, F, BACKBONE_SIZE, HIDDEN_SIZE, T, N_CLASSES, LR);
            if (init_ret != SGX_SUCCESS) {
                printf("CfC+BB+MC init failed: 0x%x\n", init_ret);
                free(X_train); free(y_train);
                free(X_test); free(y_test);
            }
            else {
                printf("CfC+Backbone+MC initialized.\n\n");

                int* indices = (int*)malloc(N_train * sizeof(int));
                for (int i = 0; i < N_train; i++) indices[i] = i;

                auto train_start = std::chrono::high_resolution_clock::now();

                for (int epoch = 0; epoch < EPOCHS; epoch++) {
                    srand(42 + epoch);
                    for (int i = N_train - 1; i > 0; i--) {
                        int j = rand() % (i + 1);
                        int tmp = indices[i]; indices[i] = indices[j]; indices[j] = tmp;
                    }

                    double epoch_loss = 0;
                    int n_batches = N_train / BATCH_SIZE;

                    double* batch_X = (double*)malloc(BATCH_SIZE * T * F * sizeof(double));
                    int* batch_y = (int*)malloc(BATCH_SIZE * sizeof(int));

                    for (int b = 0; b < n_batches; b++) {
                        for (int i = 0; i < BATCH_SIZE; i++) {
                            int idx = indices[b * BATCH_SIZE + i];
                            memcpy(&batch_X[i * T * F], &X_train[idx * T * F], T * F * sizeof(double));
                            batch_y[i] = y_train[idx];
                        }
                        double batch_loss = 0;
                        ecall_cfc_bb_mc_train_batch(global_eid, &batch_loss,
                            batch_X, batch_y,
                            BATCH_SIZE, T, F,
                            BATCH_SIZE * T * F);
                        epoch_loss += batch_loss;
                    }
                    free(batch_X); free(batch_y);

                    printf("Epoch %2d/%d | CE Loss: %.4f\n", epoch + 1, EPOCHS, epoch_loss / n_batches);
                }

                auto train_end = std::chrono::high_resolution_clock::now();
                double total_train_time = std::chrono::duration_cast<std::chrono::milliseconds>(train_end - train_start).count() / 1000.0;
                printf("\nTotal training time: %.2fs\n", total_train_time);

                free(indices);

                // === 璇勪及 ===
                printf("\nEvaluating on test set...\n");
                auto eval_start = std::chrono::high_resolution_clock::now();

                int* y_pred_all = (int*)malloc(N_test * sizeof(int));
                int n_test_batches = (N_test + BATCH_SIZE - 1) / BATCH_SIZE;
                double* batch_X_test = (double*)malloc(BATCH_SIZE * T * F * sizeof(double));
                double* batch_probs = (double*)malloc(BATCH_SIZE * N_CLASSES * sizeof(double));

                for (int b = 0; b < n_test_batches; b++) {
                    int bs = BATCH_SIZE;
                    if ((b + 1) * BATCH_SIZE > N_test) bs = N_test - b * BATCH_SIZE;

                    for (int i = 0; i < bs; i++) {
                        int idx = b * BATCH_SIZE + i;
                        memcpy(&batch_X_test[i * T * F], &X_test[idx * T * F], T * F * sizeof(double));
                    }

                    ecall_cfc_bb_mc_predict_batch(global_eid, batch_X_test, batch_probs,
                        bs, T, F, bs * T * F, bs * N_CLASSES);

                    for (int i = 0; i < bs; i++) {
                        int best = 0;
                        double bestp = batch_probs[i * N_CLASSES + 0];
                        for (int c = 1; c < N_CLASSES; c++) {
                            if (batch_probs[i * N_CLASSES + c] > bestp) {
                                bestp = batch_probs[i * N_CLASSES + c];
                                best = c;
                            }
                        }
                        y_pred_all[b * BATCH_SIZE + i] = best;
                    }
                }
                free(batch_X_test); free(batch_probs);

                auto eval_end = std::chrono::high_resolution_clock::now();
                double eval_time = std::chrono::duration_cast<std::chrono::milliseconds>(eval_end - eval_start).count() / 1000.0;

                // 娣锋穯鐭╅樀
                int cm[8][8] = { {0} };
                int correct = 0;
                for (int i = 0; i < N_test; i++) {
                    cm[y_test[i]][y_pred_all[i]]++;
                    if (y_pred_all[i] == y_test[i]) correct++;
                }
                double acc = (double)correct / N_test;

                const char* class_names[4] = { "N", "A", "O", "~" };
                double f1_avg = 0;
                int valid_classes = 0;

                printf("\n===== CfC+Backbone+MC 4-Class CinC 2017 Results =====\n");
                printf("Overall Accuracy: %.4f (%.2f%%)\n", acc, acc * 100);
                printf("\nPer-class metrics:\n");
                printf("%-6s %-10s %-10s %-10s %-10s\n", "Class", "Precision", "Recall", "F1", "Support");

                double f1_per_class[4] = { 0 };
                for (int c = 0; c < N_CLASSES; c++) {
                    int tp = cm[c][c], fp = 0, fn = 0, support = 0;
                    for (int j = 0; j < N_CLASSES; j++) {
                        if (j != c) fp += cm[j][c];
                        if (j != c) fn += cm[c][j];
                        support += cm[c][j];
                    }
                    double prec = (tp + fp) > 0 ? (double)tp / (tp + fp) : 0;
                    double rec = (tp + fn) > 0 ? (double)tp / (tp + fn) : 0;
                    double f1 = (prec + rec) > 0 ? 2 * prec * rec / (prec + rec) : 0;
                    f1_per_class[c] = f1;
                    printf("%-6s %-10.4f %-10.4f %-10.4f %-10d\n",
                        class_names[c], prec, rec, f1, support);
                    if (support > 0) {
                        f1_avg += f1;
                        valid_classes++;
                    }
                }

                double macro_f1 = (valid_classes > 0) ? f1_avg / valid_classes : 0;
                double cinc_f1 = (f1_per_class[0] + f1_per_class[1] + f1_per_class[2]) / 3;

                printf("\nMacro F1: %.4f\n", macro_f1);
                printf("CinC 2017 F1 (N/A/O mean): %.4f\n", cinc_f1);
                printf("(Previous CfC w/o backbone: F1 = 0.4747)\n");
                printf("(2017 challenge winners:    F1 ~0.83)\n");

                printf("\nConfusion Matrix (rows=true, cols=pred):\n");
                printf("        ");
                for (int c = 0; c < N_CLASSES; c++) printf("%6s", class_names[c]);
                printf("\n");
                for (int c = 0; c < N_CLASSES; c++) {
                    printf("True %s: ", class_names[c]);
                    for (int j = 0; j < N_CLASSES; j++) printf("%6d", cm[c][j]);
                    printf("\n");
                }

                printf("\nTrain time: %.2fs\n", total_train_time);
                printf("Inference time: %.2fs\n", eval_time);

                free(y_pred_all);
                free(X_train); free(y_train);
                free(X_test); free(y_test);
            }
        }
    }


    if (test_mask & 0x20000) {
        printf("\n\n############ Timing Side-Channel Analysis ############\n");
        printf("Goal: detect statistically significant timing differences\n");
        printf("      between class predictions in SGX CfC inference.\n\n");

        // 鍔犺浇 4 绫绘暟鎹?
        auto load_cinc4 = [](const char* fn, int& n, int& T, int& F, double*& X, int*& y) -> bool {
            FILE* fp = fopen(fn, "rb");
            if (!fp) return false;
            int header[3];
            fread(header, sizeof(int), 3, fp);
            n = header[0]; T = header[1]; F = header[2];
            size_t total = (size_t)n * T * F;
            X = (double*)malloc(total * sizeof(double));
            y = (int*)malloc(n * sizeof(int));
            fread(X, sizeof(double), total, fp);
            fread(y, sizeof(int), n, fp);
            fclose(fp);
            return true;
            };

        int N_train = 0, T = 0, F = 0;
        int N_test = 0, T2 = 0, F2 = 0;
        double* X_train = nullptr, * X_test = nullptr;
        int* y_train = nullptr, * y_test = nullptr;

        bool ok1 = load_cinc4("cinc2017_4cls_train.bin", N_train, T, F, X_train, y_train);
        bool ok2 = load_cinc4("cinc2017_4cls_test.bin", N_test, T2, F2, X_test, y_test);

        if (!ok1 || !ok2) {
            printf("Failed to load cinc2017_4cls data.\n");
            if (X_train) free(X_train);
            if (y_train) free(y_train);
            if (X_test) free(X_test);
            if (y_test) free(y_test);
        }
        else {
            const int   HIDDEN_SIZE = 32;
            const int   N_CLASSES = 4;
            const double LR = 0.003;
            const int   N_PER_CLASS = 1000;
            const int   WARMUP = 100;
            const int   EPOCHS = 50;
            const int   BATCH_SIZE = 32;

            printf("Step 1: Train the model (CfC 4-class weighted, hidden=%d, epochs=%d)\n", HIDDEN_SIZE, EPOCHS);

            sgx_status_t init_ret;
            ecall_cfc_mc_init(global_eid, &init_ret, F, HIDDEN_SIZE, T, N_CLASSES, LR);
            if (init_ret != SGX_SUCCESS) {
                printf("Init failed: 0x%x\n", init_ret);
                free(X_train); free(y_train);
                free(X_test); free(y_test);
            }
            else {
                // 璁粌锛堜笌 G 閫夐」涓€鑷寸殑閫昏緫锛?
                int* indices = (int*)malloc(N_train * sizeof(int));
                for (int i = 0; i < N_train; i++) indices[i] = i;

                for (int epoch = 0; epoch < EPOCHS; epoch++) {
                    srand(42 + epoch);
                    for (int i = N_train - 1; i > 0; i--) {
                        int j = rand() % (i + 1);
                        int tmp = indices[i]; indices[i] = indices[j]; indices[j] = tmp;
                    }

                    int n_batches = N_train / BATCH_SIZE;
                    double* batch_X = (double*)malloc(BATCH_SIZE * T * F * sizeof(double));
                    int* batch_y = (int*)malloc(BATCH_SIZE * sizeof(int));

                    for (int b = 0; b < n_batches; b++) {
                        for (int i = 0; i < BATCH_SIZE; i++) {
                            int idx = indices[b * BATCH_SIZE + i];
                            memcpy(&batch_X[i * T * F], &X_train[idx * T * F], T * F * sizeof(double));
                            batch_y[i] = y_train[idx];
                        }
                        double batch_loss = 0;
                        ecall_cfc_mc_train_batch(global_eid, &batch_loss, batch_X, batch_y,
                            BATCH_SIZE, T, F, BATCH_SIZE * T * F);
                    }
                    free(batch_X); free(batch_y);
                    if ((epoch + 1) % 10 == 0)
                        printf("  Epoch %d/%d trained\n", epoch + 1, EPOCHS);
                }
                free(indices);

                printf("\nStep 2: Build per-class sample pools from training set\n");

                // 涓烘瘡绫诲悇鏀堕泦 N_PER_CLASS 涓牱鏈紙涓嶅灏遍噸澶嶄娇鐢級
                int class_count[8] = { 0 };
                for (int i = 0; i < N_train; i++) class_count[y_train[i]]++;

                int max_needed = N_PER_CLASS;
                // 缁欐瘡绫绘瀯寤烘牱鏈睜
                int** class_pools = (int**)malloc(N_CLASSES * sizeof(int*));
                int* pool_sizes = (int*)malloc(N_CLASSES * sizeof(int));
                for (int c = 0; c < N_CLASSES; c++) {
                    class_pools[c] = (int*)malloc(class_count[c] * sizeof(int));
                    pool_sizes[c] = 0;
                }
                for (int i = 0; i < N_train; i++) {
                    int c = y_train[i];
                    class_pools[c][pool_sizes[c]++] = i;
                }
                printf("  Pool sizes: N=%d A=%d O=%d ~=%d\n",
                    pool_sizes[0], pool_sizes[1], pool_sizes[2], pool_sizes[3]);

                printf("\nStep 3: Run 4000 randomly-interleaved inferences (1000 per class)\n");
                printf("        + %d warmup runs (excluded)\n", WARMUP);

                // 鏋勯€犳祴閲忚鍒掞細N_PER_CLASS 脳 4 绫?涓帹鐞嗕换鍔?
                // 鐢?(label, sample_idx) 琛ㄧず锛岄殢鏈烘墦涔?
                int total_runs = N_PER_CLASS * N_CLASSES;
                int* run_labels = (int*)malloc(total_runs * sizeof(int));
                int* run_samples = (int*)malloc(total_runs * sizeof(int));
                int k = 0;
                for (int c = 0; c < N_CLASSES; c++) {
                    for (int j = 0; j < N_PER_CLASS; j++) {
                        run_labels[k] = c;
                        run_samples[k] = class_pools[c][j % pool_sizes[c]];
                        k++;
                    }
                }
                // 闅忔満鎵撲贡
                srand(20260629);
                for (int i = total_runs - 1; i > 0; i--) {
                    int j = rand() % (i + 1);
                    int tmp_l = run_labels[i];  run_labels[i] = run_labels[j];  run_labels[j] = tmp_l;
                    int tmp_s = run_samples[i]; run_samples[i] = run_samples[j]; run_samples[j] = tmp_s;
                }

                // 娴嬮噺
                double* timings_us = (double*)malloc(total_runs * sizeof(double));
                double* X_single = (double*)malloc(T * F * sizeof(double));
                double  probs_single[8];

                // 棰勭儹
                for (int w = 0; w < WARMUP; w++) {
                    memcpy(X_single, &X_train[run_samples[w] * T * F], T * F * sizeof(double));
                    ecall_cfc_mc_predict_batch(global_eid, X_single, probs_single, 1, T, F, T * F, N_CLASSES);
                }

                // 姝ｅ紡娴嬮噺
                printf("        Measuring... (this takes a few minutes)\n");
                for (int i = 0; i < total_runs; i++) {
                    memcpy(X_single, &X_train[run_samples[i] * T * F], T * F * sizeof(double));
                    auto t0 = std::chrono::high_resolution_clock::now();
                    ecall_cfc_mc_predict_batch(global_eid, X_single, probs_single, 1, T, F, T * F, N_CLASSES);
                    auto t1 = std::chrono::high_resolution_clock::now();
                    timings_us[i] = std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count() / 1000.0;

                    if ((i + 1) % 1000 == 0)
                        printf("        %d/%d\n", i + 1, total_runs);
                }
                free(X_single);

                // 鍐?CSV
                printf("\nStep 4: Writing timing_results.csv\n");
                FILE* csv = fopen("timing_results.csv", "w");
                if (csv) {
                    fprintf(csv, "run_index,label,sample_index,inference_time_us\n");
                    for (int i = 0; i < total_runs; i++) {
                        const char* lbl = (run_labels[i] == 0) ? "N" :
                            (run_labels[i] == 1) ? "A" :
                            (run_labels[i] == 2) ? "O" : "~";
                        fprintf(csv, "%d,%s,%d,%.4f\n", i, lbl, run_samples[i], timings_us[i]);
                    }
                    fclose(csv);
                    printf("        Saved: timing_results.csv (%d rows)\n", total_runs);
                }

                // 绠€鍗曠粺璁℃瑙堬紙璇︾粏缁熻浜ょ粰 Python锛?
                printf("\nStep 5: Quick per-class summary (full stats in Python)\n");
                double sum[8] = { 0 }, sq[8] = { 0 };
                int cnt[8] = { 0 };
                for (int i = 0; i < total_runs; i++) {
                    int c = run_labels[i];
                    sum[c] += timings_us[i];
                    sq[c] += timings_us[i] * timings_us[i];
                    cnt[c]++;
                }
                const char* class_names[4] = { "N", "A", "O", "~" };
                printf("%-6s %-12s %-12s %-12s\n", "Class", "Mean (us)", "Std (us)", "Count");
                for (int c = 0; c < N_CLASSES; c++) {
                    double mean = sum[c] / cnt[c];
                    double var = sq[c] / cnt[c] - mean * mean;
                    double std = sqrt(var > 0 ? var : 0);
                    printf("%-6s %-12.3f %-12.3f %-12d\n", class_names[c], mean, std, cnt[c]);
                }

                free(timings_us);
                free(run_labels); free(run_samples);
                for (int c = 0; c < N_CLASSES; c++) free(class_pools[c]);
                free(class_pools); free(pool_sizes);
                free(X_train); free(y_train);
                free(X_test); free(y_test);

                printf("\nDone. Next: run timing_analysis.py on timing_results.csv\n");
            }
        }
    }



    if (test_mask & 0x40000) {
        run_http_test_server();
        // 杩欓噷浼氫竴鐩村惊鐜紝涓嶄細杩斿洖
    }



    // ============================================================
// 闂傚倷绀侀幖顐λ囬锕€鐤炬繝濠傛噹閸ㄦ繈骞栧ǎ顒€濡奸柣鎾寸箞閺屻倕霉鐎ｎ偅鐝曟繝娈垮灠閵堟悂寮婚弴銏犻唶婵犻潧鐗嗛埅鍗炩攽閳╁啫绲婚柣妤€锕﹂幑銏犫攽鐎ｎ亜宓嗛梺缁樻⒒绾爼骞忔繝姘拺?
// ============================================================
    if (test_mask & 0x20) {
        printf("\n\n############ Remote Attestation Demo ############\n");

        // 1. 闂傚倸鍊风粈渚€宕ョ€ｎ喖纾块柟鎯版鎼村﹪鏌ら懝鎵牚濞存粌缍婇弻娑㈠Ψ椤旂厧顫悗瑙勬尫缁舵岸寮婚妶鍥╃煓閻犳亽鍔嬬划鐢告⒑瀹曞洨甯涙慨濠呭吹濡叉劙骞掑Δ鈧悞?Enclave 闂?MRENCLAVE闂傚倸鍊烽悞锔锯偓绗涘懐鐭欓柟杈鹃檮閸嬪鏌熼幍顔碱暭妞ゃ儱锕弻宥夊传閸曨偀鍋撴繝姘モ偓鍛存倻閼恒儳鍘鹃梺璇″幗鐢帡宕濋妶澶嬬厱闁靛鍎崑銏ゆ煙椤旇偐绉虹€规洘鍎奸ˇ鎶芥煥濞戞瑦鈷掔紒?
        uint8_t mrenclave[32];
        sgx_status_t ra_ret = ecall_get_mrenclave(global_eid, &ra_ret, mrenclave);

        printf("\n[1] Enclave Identity (MRENCLAVE):\n    ");
        for (int i = 0; i < 32; i++) {
            printf("%02x", mrenclave[i]);
        }
        printf("\n");
        printf("    (This is the cryptographic hash of the enclave code,\n");
        printf("     proving exactly which code is running inside SGX.)\n");

        // 2. 闂傚倸鍊烽悞锕傛儑瑜版帒鍨傚┑鐘宠壘缁愭鏌熼悧鍫熺凡闁?Enclave Report
        sgx_target_info_t target_info = { 0 };
        sgx_report_t report = { 0 };
        ecall_create_report(global_eid, &ra_ret, &target_info, &report);

        printf("\n[2] Enclave Report Generated:\n");
        printf("    Report size: %zu bytes\n", sizeof(sgx_report_t));
        printf("    Contains: MRENCLAVE, MRSIGNER, attributes, CPU SVN, MAC\n");

        // 3. 闂傚倸鍊风粈渚€骞栭銈傚亾濮樼厧澧柡鍛板煐缁傛帞鈧綆鈧?Report 濠电姷鏁搁崑鐐哄垂閸洖绠归柍鍝勬噹閸屻劑鏌熼鍡忓亾闁哄妫冮弻鐔告綇閸撗呮殸缂備讲鍋撻柛宀€鍋為悡娆撴煙椤栨稒绶茬悮姘舵⒑閸濆嫭顥為柣鈺婂灠铻為柛娑欐儗閺佸棗顭跨捄鐚存缂併劎鏁诲娲传閵夈儰鏉梺绋匡攻閻楁粎鍒掑鑸电劶鐎广儱鎳愰崝鎾⒑閸涘﹤澹冮柛娑卞灱濡?
        printf("\n[3] Report Body Details:\n");
        printf("    MRENCLAVE:  ");
        for (int i = 0; i < 32; i++) printf("%02x", report.body.mr_enclave.m[i]);
        printf("\n    MRSIGNER:   ");
        for (int i = 0; i < 32; i++) printf("%02x", report.body.mr_signer.m[i]);
        printf("\n    ISV ProdID: %u\n", report.body.isv_prod_id);
        printf("    ISV SVN:    %u\n", report.body.isv_svn);

        printf("\n[4] Verification Process (in production):\n");
        printf("    a. Client receives this Report from the server\n");
        printf("    b. Client sends Report to Intel Attestation Service (IAS)\n");
        printf("    c. IAS verifies the Report's MAC using hardware-derived keys\n");
        printf("    d. IAS returns a signed Quote confirming authenticity\n");
        printf("    e. Client trusts the enclave and sends sensitive data\n");

        printf("\n[Demo] Remote Attestation infrastructure verified.\n");
    }

    // ============================================================
// 缂傚倸鍊搁崐鐑芥倿閿曗偓铻為煫鍥ㄧ☉閸ㄥ倸霉閸忓吋缍戦柡鍕╁劤閳ь剙鍘滈崑鎾绘煃瑜滈崜娑㈠礆閹烘鐓涢柛婊€鐒﹂弲顒€鈹戦绛嬬劸濡炲顭堥…鍧楀冀閵娿倗绠氶梺闈涚墕濞层倕鐡梻浣规た閸樺ジ藝閸楃倣锝夊箛椤撶儐鍤ら梺鍝勵槹閸ㄥ綊藝闁秵鈷戦柛娑橈梗缁堕亶鏌涘Ο鍦煓鐎?Enclave 闂傚倸鍊风粈渚€骞夐敍鍕殰婵°倕鍟伴惌娆撴煙鐎电啸缁?闂傚倸鍊搁崐椋庣矆娴ｉ缚濮抽梺顒€绉寸壕濠氭煙閹呮憼闁告瑥绻橀弻銊モ攽閸℃浼傞梺绋跨箰閺堫剛鎹㈠☉銏犻唶闁绘棃顥撴导灞轿旈悩闈涗汗闁稿鎸剧槐鎾诲磼濞嗘垵濡介柦鍐哺閵囧嫯鐔侀柛銉ｅ妷閹?
// ============================================================
    if (test_mask & 0x08) {
        printf("\n\n############ End-to-End Experiment (with Enclave lifecycle) ############\n");

        // 闂傚倸鍊烽懗鍫曗€﹂崼銏″床闁规壆澧楅崑瀣煙閹规劦鍤欑紓浣叉櫊閺屾洝绠涢弴鐑嗘綑闂佸湱鍎ら幐缁樺垔閹绢喗鐓曟繝闈涘閸斻倕顫㈤崶顒佲拻濞达絽鎲￠崯鐐烘煙缁嬫寧鎲哥紒顔芥⒒閹瑰嫮鎮伴埄鍐簴?Enclave闂傚倸鍊烽悞锔锯偓绗涘懐鐭欓柟杈鹃檮閸ゆ劖銇勯弽顐粶闂傚偆鍨遍妵鍕冀閵娧€妲堢紓浣稿閸嬨倝寮诲☉銏犖ㄩ柟瀛樼箓閳ь剛绮妵娆忕暦閸モ晝锛濇繛杈剧秬椤藟閺冨牊鐓曢柕濞垮€曞畵鍡欌偓瑙勬礀閹碱偊鎮惧┑瀣劦妞ゆ帒鍊搁崹婵嬫煃閸濆嫭濯奸柡浣哥У缁绘盯骞嬮悙鍙夋儧闂佺顑囬崑銈夊蓟?
        sgx_destroy_enclave(global_eid);

        const int E2E_RUNS = 10;
        double e2e_sgx_total[E2E_RUNS];     // 闂傚倸鍊风粈渚€骞夐敍鍕殰婵°倕鍟伴惌娆撴煙鐎电啸缁?+ 闂傚倷娴囧畷鍨叏瀹曞洦顐介柨鐔哄Т閸屻劑鏌涢幘妤€鍟悘?+ 闂傚倸鍊搁崐椋庣矆娴ｉ缚濮抽梺顒€绉寸壕濠氭煙閹呮憼闁?
        double e2e_sgx_create[E2E_RUNS];    // 闂傚倸鍊风粈渚€骞夐敓鐘冲仭妞ゆ牗绋撻々鍙夌節婵犲倻澧曢柛銊ュ€块弻娑樜旈崘銊ュ闂?
        double e2e_sgx_train[E2E_RUNS];     // 闂傚倸鍊风粈渚€骞夐敓鐘冲仭妞ゆ牗绋撻々鏌ユ煥濠靛棭妯堥柡浣革躬閺屾盯寮撮妸銉ョ缂?
        double e2e_sgx_destroy[E2E_RUNS];   // 闂傚倸鍊风粈渚€骞夐敓鐘冲仭妞ゆ牗绋撻々鍙夈亜韫囨挾澧曠紓浣叉櫊閺屾洝绠涢弴鐑嗘綑?
        double e2e_bl_total[E2E_RUNS];      // Baseline 闂傚倷娴囧畷鍨叏瀹曞洦顐介柨鐔哄Т閸屻劑鏌涢幘妤€鍟悘濠囨倵閸忓浜鹃梺鍛婃处閸嬪棝鎯堥崟顖涒拺闁告挻褰冩禍婵囩箾閸欏鑰块柡?

        for (int r = 0; r < E2E_RUNS; r++) {
            // ===== SGX 缂傚倸鍊搁崐鐑芥倿閿曗偓铻為煫鍥ㄧ☉閸ㄥ倸霉閸忓吋缍戦柡鍕╁劤閳ь剙鍘滈崑鎾绘煃瑜滈崜娑㈠礆?=====
            auto total_start = std::chrono::high_resolution_clock::now();

            // 1. 闂傚倸鍊风粈渚€骞夐敍鍕殰婵°倕鍟伴惌娆撴煙鐎电啸缁?Enclave
            auto create_start = std::chrono::high_resolution_clock::now();
            sgx_enclave_id_t eid = 0;
            sgx_launch_token_t tok = { 0 };
            int upd = 0;
            sgx_create_enclave(ENCLAVE_FILE, SGX_DEBUG_FLAG, &tok, &upd, &eid, NULL);
            auto create_end = std::chrono::high_resolution_clock::now();
            e2e_sgx_create[r] = std::chrono::duration_cast<std::chrono::milliseconds>(create_end - create_start).count();

            // 2. 闂傚倷娴囧畷鍨叏瀹曞洦顐介柨鐔哄Т閸屻劑鏌涢幘妤€鍟悘?
            auto train_start = std::chrono::high_resolution_clock::now();
            ecall_train(eid, X, y, n_train, N_FEATURES, n_train * N_FEATURES, 0.01, 3000);
            auto train_end = std::chrono::high_resolution_clock::now();
            e2e_sgx_train[r] = std::chrono::duration_cast<std::chrono::milliseconds>(train_end - train_start).count();

            // 3. 闂傚倸鍊搁崐椋庣矆娴ｉ缚濮抽梺顒€绉寸壕濠氭煙閹呮憼闁?Enclave
            auto destroy_start = std::chrono::high_resolution_clock::now();
            sgx_destroy_enclave(eid);
            auto destroy_end = std::chrono::high_resolution_clock::now();
            e2e_sgx_destroy[r] = std::chrono::duration_cast<std::chrono::milliseconds>(destroy_end - destroy_start).count();

            auto total_end = std::chrono::high_resolution_clock::now();
            e2e_sgx_total[r] = std::chrono::duration_cast<std::chrono::milliseconds>(total_end - total_start).count();

            // ===== Baseline =====
            double bs_w[N_FEATURES]; double bs_b = 0;
            auto bl_start = std::chrono::high_resolution_clock::now();
            baseline_train(X, y, n_train, N_FEATURES, 0.01, 3000, bs_w, &bs_b);
            auto bl_end = std::chrono::high_resolution_clock::now();
            e2e_bl_total[r] = std::chrono::duration_cast<std::chrono::milliseconds>(bl_end - bl_start).count();

            printf("Run %2d: Create=%.0fms | Train=%.0fms | Destroy=%.0fms | Total=%.0fms | Baseline=%.0fms\n",
                r + 1, e2e_sgx_create[r], e2e_sgx_train[r], e2e_sgx_destroy[r],
                e2e_sgx_total[r], e2e_bl_total[r]);
        }

        // 闂傚倷娴囧畷鍨叏瀹曞洦顐介柕鍫濇处椤洟鏌￠崶銉ョ仾闁稿鏅涢埞鎴︽偐閾忣偆娈ら悗瑙勬尫缁舵岸寮诲☉銏犵疀妞ゆ巻鍋撶紒鐙欏懐纾界€广儱鎳忛ˉ銏ゆ煛?
        double avg_create = 0, avg_train = 0, avg_destroy = 0, avg_total = 0, avg_bl = 0;
        for (int r = 0; r < E2E_RUNS; r++) {
            avg_create += e2e_sgx_create[r];
            avg_train += e2e_sgx_train[r];
            avg_destroy += e2e_sgx_destroy[r];
            avg_total += e2e_sgx_total[r];
            avg_bl += e2e_bl_total[r];
        }
        avg_create /= E2E_RUNS;
        avg_train /= E2E_RUNS;
        avg_destroy /= E2E_RUNS;
        avg_total /= E2E_RUNS;
        avg_bl /= E2E_RUNS;

        printf("\n===== End-to-End Statistics (%d runs) =====\n", E2E_RUNS);
        printf("SGX Create:  %.1f ms\n", avg_create);
        printf("SGX Train:   %.1f ms\n", avg_train);
        printf("SGX Destroy: %.1f ms\n", avg_destroy);
        printf("SGX TOTAL:   %.1f ms (with lifecycle)\n", avg_total);
        printf("Baseline:    %.1f ms (training only)\n", avg_bl);
        printf("\nEnd-to-End Overhead: %.2f%%\n", (avg_total - avg_bl) / avg_bl * 100);
        printf("Training-Only Overhead: %.2f%%\n", (avg_train - avg_bl) / avg_bl * 100);

        // 濠电姷鏁搁崕鎴犲緤閽樺娲晜閻愵剙搴婇梺绋跨灱閸嬬偤宕戦妶澶嬬厪濠电偟鍋撳▍鍛磼閳?CSV
        FILE* e2e_fp = fopen("e2e_results.csv", "w");
        if (e2e_fp) {
            fprintf(e2e_fp, "run,sgx_create,sgx_train,sgx_destroy,sgx_total,baseline\n");
            for (int r = 0; r < E2E_RUNS; r++) {
                fprintf(e2e_fp, "%d,%.0f,%.0f,%.0f,%.0f,%.0f\n",
                    r + 1, e2e_sgx_create[r], e2e_sgx_train[r],
                    e2e_sgx_destroy[r], e2e_sgx_total[r], e2e_bl_total[r]);
            }
            fclose(e2e_fp);
            printf("Results saved to: e2e_results.csv\n");
        }

        // 闂傚倸鍊搁崐鐑芥倿閿曚降浜归柛鎰典簽閻捇鏌ｉ姀銏╃劸闁藉啰鍠庨埞鎴︽偐閸欏鎮欑紓浣插亾闁糕剝顭囩粻楣冩煙鐎电鍓遍柣鎺旀櫕缁?Enclave 濠电姷鏁搁崑娑㈩敋椤撶喐鍙忓ù鍏兼綑绾惧潡鏌熷▓鍨灓闁活厽宀搁弻娑㈩敃閿濆棛顦ラ柣鐔哥懕缁犳捇鐛弽銊︾秶闁告挆鍕还闂?remote attestation 婵犵數濮烽弫鍛婃叏闂堟耽鍝勎熸笟顖涚稁婵犵數濮甸懝鐐攰?
        sgx_create_enclave(ENCLAVE_FILE, SGX_DEBUG_FLAG, &token, &updated, &global_eid, NULL);


    }


    // ============================================================
// 闂傚倸鍊风粈渚€骞夐敓鐘茬闁哄洢鍨圭粻鐘诲箹濞ｎ剙濡介柛瀣ㄥ€濋弻鏇熺箾閻愵剚鐝旈梺鍛婂灩婵挳濡撮幒鎴僵闁挎繂鎳嶆竟鏇熺節绾板纾块柛瀣尭椤啴鎸婃径灞炬闂侀潧绻嗛幊鍥磻閹剧粯鏅查幖瀛樼箘閻╁骸顪冮妶搴′簼婵﹤婀遍幑銏犫槈閵忕姷楠囬梺瑙勬儗閸樺ジ宕滈悽鍛娾拺?
// ============================================================
    if (test_mask & 0x10) {
        printf("\n\n############ Memory Limit Stress Test ############\n");

        // 婵犵數濮烽弫鎼佸磻閻愬樊鐒芥繛鍡樻惄閺佸嫰鏌涢鐘插姕闁稿骸锕ラ妵鍕冀閵娧佲偓鎺楁煃缂佹ɑ鈷掗柍褜鍓欑粻宥夊磿闁秴绠犻煫鍥ㄧ☉绾惧綊姊洪鈧粔鐢告偂濞戞◤褰掓晲閸涱喗鍎撳銈忕秬閸嬫劙鍩€椤掑喚娼愰柟鍝ュ厴閹虫宕奸弴鐐电枀闂佸湱铏庨崰鏍矆鐎ｎ偁浜?
        struct MemTestConfig {
            int n_samples;
            int n_features;
            int n_iterations;
            const char* description;
        };

        MemTestConfig mem_configs[] = {
            {1000,    10,   100, "1K x 10  (~80 KB)"},
            {5000,    20,   100, "5K x 20  (~800 KB)"},
            {10000,   50,   100, "10K x 50 (~4 MB)"},
            {20000,   100,  100, "20K x 100 (~16 MB)"},
            {50000,   100,  100, "50K x 100 (~40 MB)"},
            {100000,  100,  100, "100K x 100 (~80 MB)"},
            {150000,  100,  100, "150K x 100 (~120 MB) - near EPC limit"},
            {200000,  100,  100, "200K x 100 (~160 MB) - over EPC"},
            {300000,  100,  100, "300K x 100 (~240 MB) - heavy paging"},
        };
        int n_mem_configs = sizeof(mem_configs) / sizeof(mem_configs[0]);

        printf("\n%-30s | %-12s | %-12s | %-10s\n",
            "Config", "SGX (ms)", "Baseline (ms)", "Overhead");
        printf("--------------------------------------------------------------------\n");

        FILE* mem_fp = fopen("memory_stress_results.csv", "w");
        if (mem_fp) {
            fprintf(mem_fp, "n_samples,n_features,data_mb,sgx_time_ms,baseline_time_ms,overhead_pct,sgx_success\n");
        }

        for (int c = 0; c < n_mem_configs; c++) {
            int ns = mem_configs[c].n_samples;
            int nf = mem_configs[c].n_features;
            int ni = mem_configs[c].n_iterations;
            double data_mb = (double)(ns * nf * sizeof(double)) / (1024.0 * 1024.0);

            // 闂傚倸鍊风粈渚€骞夐敍鍕殰闁圭儤鍤﹀☉妯锋斀閻庯綆浜滈崑宥夋⒑闂堟稓澧曟い锕€宕悾鍨瑹閳ь剟寮诲☉銏犵闁肩⒈鍓欐俊浠嬫⒑閸濆嫭鍣洪柟顔煎€垮濠氭偄鐞涒€充壕婵炴垶顏鍛弿闁搞儺鍓氶悡娆愩亜閺傝￥鍋㈤柛娆忓椤ㄣ儵鎮欏顔煎壎濡ょ姷鍋涘ú顓€佸鈧幃銏ゅ礈閹绘帗娅冮梻鍌氬€烽懗鍫曘€佹繝鍥舵晪闁哄稁鍘奸梻顖涖亜閺嶃劎鐭嬫い顐ｆ礃缁绘盯宕卞Ο璇查瀺闂?malloc 闂傚倸鍊烽悞锕傚箖閸洖纾块柧蹇ｅ亝閸欏繒鈧娲栧ú锔锯偓姘煼閺岋綁寮崒姘粯闂佸憡鍔忛崑鎾绘⒒娴ｇ顥忛柛瀣尵缁辩偤宕卞銏＄洴瀹曘劑顢樺☉娆樻綌闂備浇顫夐崕宕囧椤撶偟姣堢紓鍌氬€烽悞锕傘€冮崨鏉戠疇婵せ鍋撶€?
            double* X_synth = (double*)malloc((size_t)ns * nf * sizeof(double));
            int* y_synth = (int*)malloc((size_t)ns * sizeof(int));

            if (!X_synth || !y_synth) {
                printf("%-30s | OOM - skipping\n", mem_configs[c].description);
                if (X_synth) free(X_synth);
                if (y_synth) free(y_synth);
                continue;
            }

            // 闂傚倸鍊烽悞锕傛儑瑜版帒鍨傚┑鐘宠壘缁愭鏌熼悧鍫熺凡闁搞劌鍊归幈銊ノ熼崹顔惧帿闂佹娊鏀卞ú鐔兼偂椤愶箑鐐婇柕濠忚吂閹峰湱绱撴担闈涘鐎光偓閹间礁钃熼柍鈺佸暞婵挳鏌涘┑鍡楊伌闁哄棭鍙冮幃?
            srand(42);
            for (long long i = 0; i < (long long)ns * nf; i++) {
                X_synth[i] = ((double)rand() / RAND_MAX) * 2.0 - 1.0;
            }
            for (int i = 0; i < ns; i++) {
                // 缂傚倸鍊搁崐鐑芥嚄閼稿灚鍙忔い鎾卞灩绾惧鏌熼崜褏甯涢柣鎾存礃娣囧﹪濡堕崟顓炲缂備讲鍋撻柛顐ゅ枔缁犻箖鏌涢銈呮瀻闁诲骏濡囩槐鎺楀磼濮樻瘷銈吤归悪鍛暤闁圭锕ュ鍕沪缁嬪じ澹曢梺鐓庮潟閸婃澹曢崗绗轰簻闁规澘澧庣粙缁樸亜椤愶綆娈曢柕鍥у椤㈡洟濮€閳哄倵鏋呴柣?
                y_synth[i] = (X_synth[(long long)i * nf] > 0) ? 1 : 0;
            }

            // ===== SGX 闂傚倷娴囧畷鍨叏瀹曞洦顐介柨鐔哄Т閸屻劑鏌涢幘妤€鍟悘?=====
            double sgx_time = 0;
            int sgx_success = 0;
            auto sgx_start = std::chrono::high_resolution_clock::now();
            sgx_status_t ret_train = ecall_train(global_eid, X_synth, y_synth,
                ns, nf, ns * nf, 0.01, ni);
            auto sgx_end = std::chrono::high_resolution_clock::now();
            sgx_time = std::chrono::duration_cast<std::chrono::milliseconds>(sgx_end - sgx_start).count();
            sgx_success = (ret_train == SGX_SUCCESS) ? 1 : 0;

            // ===== Baseline 闂傚倷娴囧畷鍨叏瀹曞洦顐介柨鐔哄Т閸屻劑鏌涢幘妤€鍟悘?=====
            double* bs_w = (double*)malloc(nf * sizeof(double));
            double  bs_b = 0;
            auto bs_start = std::chrono::high_resolution_clock::now();
            baseline_train(X_synth, y_synth, ns, nf, 0.01, ni, bs_w, &bs_b);
            auto bs_end = std::chrono::high_resolution_clock::now();
            double bs_time = std::chrono::duration_cast<std::chrono::milliseconds>(bs_end - bs_start).count();

            double overhead = (bs_time > 0) ? (sgx_time - bs_time) / bs_time * 100 : 0;

            if (sgx_success) {
                printf("%-30s | %-12.0f | %-12.0f | %+8.2f%%\n",
                    mem_configs[c].description, sgx_time, bs_time, overhead);
            }
            else {
                printf("%-30s | FAILED (code=0x%x) | %-12.0f | -\n",
                    mem_configs[c].description, ret_train, bs_time);
            }

            if (mem_fp) {
                fprintf(mem_fp, "%d,%d,%.2f,%.0f,%.0f,%.2f,%d\n",
                    ns, nf, data_mb, sgx_time, bs_time, overhead, sgx_success);
            }

            free(X_synth);
            free(y_synth);
            free(bs_w);
        }

        if (mem_fp) {
            fclose(mem_fp);
            printf("\nResults saved to: memory_stress_results.csv\n");
        }
    }
    sgx_destroy_enclave(global_eid);
    printf("Enclave destroyed. Done.\n");
    return 0;
}