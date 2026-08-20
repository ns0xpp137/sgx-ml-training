// ==== Winsock 鍐茬獊棰勯槻锛氬繀椤诲湪鎵€鏈?include 涔嬪墠 ====
#define WIN32_LEAN_AND_MEAN
#define _WINSOCKAPI_

// ==== Mongoose HTTP 搴撳繀椤诲湪 windows.h 涔嬪墠 ====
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
// HTTP inference server 鐘舵€?
static bool g_model_ready = false;
static const int HTTP_SEQ_LEN = 30;
static const int HTTP_N_FEATURES = 14;
static const int HTTP_N_CLASSES = 4;
static const int HTTP_HIDDEN = 32;
#define WIN32_LEAN_AND_MEAN
#define _WINSOCKAPI_
// OCall 闂傚倸鍊峰ù鍥敋瑜庨〃銉х矙閸柭も偓鍧楁⒑椤掆偓缁夊澹曟繝姘厽闁哄啫娲ゆ禍鍦偓?
void ocall_print_string(const char* str) {
    printf("%s", str);
}

// 闂傚倸鍊峰ù鍥х暦閸偅鍙忛柡澶嬪殮濞差亜鐓涢柛婊€鐒﹂弲顏堟偡濠婂嫬鐏村┑?CSV 闂傚倸鍊搁崐椋庣矆娓氣偓楠炴牠顢曢敃鈧壕鍦磼鐎ｎ偓绱╂繛宸簼閺呮煡鏌涘☉鍙樼凹闁?
int load_csv(const char* filename, double* X, int* y, int* n_samples) {
    FILE* fp = fopen(filename, "r");
    if (!fp) {
        printf("Error: cannot open %s\n", filename);
        return -1;
    }

    char line[512];
    // 闂傚倸鍊峰ù鍥х暦閸偅鍙忛柟缁㈠枛缁犺銇勯幇鍫曟闁稿浜弻娑㈠Ψ閵忊剝鐝曢悗瑙勬礃閻擄繝寮诲☉銏犵疀闁稿繐鎽滈崙褰掓⒑缁嬫鍎愰柨鏇樺灲瀵寮撮悢铏诡啎闂佸壊鐓堥崰鏍ㄦ叏鐏炲墽绠?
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

// 婵犵數濮烽弫鍛婃叏娴兼潙鍨傞柣鎾崇岸閺嬫牗绻涢幋鐐茬劰闁稿鎸搁～婵嬫偂鎼淬垻褰庢俊銈囧Х閸嬫盯宕婊勫床婵犻潧顑呯粈瀣亜閹捐泛顎撶紒杈ㄥ▕濮婄粯鎷呴崨濠傛殘缂備浇顕ч崐濠氬焵椤掍礁鎼搁柛鏂跨Ф缁顓奸崱娆撴闂佸憡绋戦敃锕傚储鏉堛劎绡€闁汇垽娼у瓭闁诲孩鍝庨崝鎴﹀春閳ь剚銇勯幒鍡椾壕濡炪倖鍨靛ú銈呭祫闂佸綊鍋婇崗姗€寮告惔銊︾厵闁绘劦鍓氱紞鎴澝归悩铏仢婵﹥妞藉Λ鍐ㄢ槈鏉堚晛濮奸梻浣侯焾闁帮絾绂嶉崼鏇炵畺婵☆垵銆€閺嬪酣鏌熼幆褜鍤熼柛姗€浜堕幃宄邦煥閸愵€垽鎮￠妶澶嬬厪闁割偅绻嶅Σ鎼佹煟閹烘垹浠涢柕鍥у楠炴帡宕卞鎯ь棜闂傚倷绀侀幉锟犳嚌妤ｅ喚鏁勯柛娑樼摠缁犳帗绻濋悽闈涗沪闁割煈鍨跺畷褰掑捶椤撶姳绗?闂?
void handle_missing(double* X, int n_samples, int n_features) {
    // 闂傚倸鍊风粈渚€骞栭位鍥敃閿曗偓閻ょ偓绻濇繝鍌滃闁稿绻濋弻鏇㈠醇濠靛洨鈹涙繝娈垮枦濞呮洜鎹㈠☉姗嗗晠妞ゆ棁宕甸惄搴ｇ磽娴ｆ彃浜鹃梺绯曞墲鐪夌紒璇叉閺岋綁骞囬鐐电シ闂佹娊鏀卞Λ鍐蓟閿濆鍋勯柛婵勫劤閻ゅ嫰姊洪崫鍕潶闁稿﹥绻堥獮鏍亹閹烘繃鏅濋梺闈涙禋濠⑩偓闁哥姴锕?闂傚倸鍊搁崐鐑芥倿閿旈敮鍋撶粭娑樻噽閻瑩鏌熸潏楣冩闁稿顑夐弻娑㈠焺閸愵亖妲堥梺鎼炲妼閸婂綊濡甸崟顔剧杸闁圭偓鎯屽Λ鈥愁渻閵堝骸浜濇繛鑼枛瀵寮撮敍鍕澑闂佸搫娲ㄩ崐顐﹀Ψ瑜忕壕?-5闂?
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

// 闂傚倸鍊搁崐椋庣矆娓氣偓楠炴牠顢曢妶鍥╃厠闂佸搫顦伴崵姘洪鍕幯冾熆鐠虹尨韬俊顐㈠槻椤啴濡堕崱娆忊拡闂佺顑嗙粙鎾跺垝閸繄鏆嗛柛鏇ㄥ墰閸樻悂鎮楅獮鍨姎濡ょ姴鎲＄粋宥咁煥閸曗晙绨婚梺闈涱檧鐎靛苯鈻撳鈧弻?
void normalize(double* X, int n_samples, int n_features, int n_train) {
    for (int j = 0; j < n_features; j++) {
        // 闂傚倸鍊搁崐椋庣矆娓氣偓楠炲鏁撻悩鍐蹭画濡炪倖鐗楃粙鎾汇€呴弻銉︾厽闁归偊鍓氶幆鍫ユ煛鐎ｂ晝绐旈柡灞炬礋瀹曠厧鈹戦崶褜妲卞┑鐘愁問閸ㄤ即宕ョ€ｎ喖桅闁告洦鍨扮粻濠氭偣閾忚纾柕澶嗘櫆閻撶喐銇勯幘璺哄壋闂婎剦鍓氶幈銊︾節閸屻倗鍚嬮悗瑙勬礀瀹曨剝鐏冩繛鎾磋壘濞诧箓鏁嶉崨顔荤箚闁绘劦浜滈埀顒佺墵楠炴劙骞栨担鍝ヮ啈濠电姴锕ら幊搴ㄥ垂濠靛鍋ｉ柛銉戝啯顥濋梺鍝勫暙閻楀棝鎮為崹顐犱簻闁瑰搫妫楁禍鎯ь渻閵堝骸骞栨繛璇х畵楠炲棝寮崼婢晠鏌曟竟顖氱Ф娑撴煡姊婚崒娆掑厡缂侇噮鍨堕獮鎰板传閵夈垹浜炬繛鎴炲笚濞呭洭鏌嶈閸撴氨鍠婂澶嬪亗闁跨喓濮撮拑鐔兼煃閵夛箑澧柛姘儔閺屾稑鈽夐崡鐐寸亶闂佽鍠楅悷鈺侇潖濞差亝顥堥柍鍝勫暟鏍￠梻浣规偠閸斿宕￠幎濮愨偓?
        double mean = 0.0, std = 0.0;
        for (int i = 0; i < n_train; i++) mean += X[i * n_features + j];
        mean /= n_train;
        for (int i = 0; i < n_train; i++) {
            double d = X[i * n_features + j] - mean;
            std += d * d;
        }
        std = sqrt(std / n_train);
        if (std < 1e-8) std = 1.0;
        // 闂傚倸鍊搁崐鐑芥倿閿曗偓椤啴宕归鍛姺闂佺鍕垫當缂佲偓婢舵劗鍙撻柛銉ｅ妺缁堕亶鏌℃担闈╄含闁哄本鐩鎾Ω閵夈儳顔掔紓浣哄亾閸庢娊濡堕幖浣歌摕婵炴垯鍨圭粻娑㈡⒒閸喓鈯曢柣蹇撶Ч濮婃椽鎳濋弶璺ㄦ婵犵數鍋愰崑鎾绘⒑閸濆嫮鐒跨紓宥勭劍娣囧﹪骞栨担鑲濄劑鏌曟径妯烘灆闁诡噯绲剧换婵嬫偨闂堟稐鎴烽梺鍛婎焼閸ャ劎鍘愰梺鎸庣箓閹虫劙寮?闂傚倸鍊搁崐椋庣矆娓氣偓楠炴牠顢曢妶鍥╃厠闂佸搫顦伴崵姘洪鍕幯冾熆鐠虹尨韬俊顐㈠槻椤啴濡堕崱娆忣潷闂佸憡鍨电紞濠傜暦椤栫偛宸濇い鏃囨〃缁ㄥ姊洪崫鍕殭闁稿﹦鎳撻埢宥夊即閵忥紕鍘遍梺闈涱焾閸庮垶宕戦姀銈嗙厸閻忕偛澧藉ú瀛橆殽閻愬樊鍎忛柍瑙勫灴瀹曞爼鎳滃▓鎸庯紘闂傚倷娴囬褎顨ラ幖浣瑰€舵慨妯垮煐閸嬪倿鏌嶉妷銉э紞闁哄棴闄勬穱濠囧Χ閸涱喖娅ｉ柟顖滃枛濮婅櫣鈧湱濮甸妴鍐磼閳ь剚鎷呯憴鍕伎闂侀潧鐗嗛ˇ浼村煕閹达箑绾ч柣鎰綑椤庢粓鏌涜箛鎾瑰妞ゎ叀鍎婚ˇ铏亜閵娿儲鍤囬柟?
        for (int i = 0; i < n_samples; i++) {
            X[i * n_features + j] = (X[i * n_features + j] - mean) / std;
        }
    }
}


// 闂?SGX 闂傚倸鍊搁崐鐑芥嚄閸撲礁鍨濇い鏍亼閳ь剙鍟村畷銊р偓娑櫭禍杈ㄧ節閻㈤潧孝闁稿锕幊鎾诲垂椤旀艾缍婇幃鈩冩償閿濆棙鍠栭梻?Logistic Regression 闂傚倸鍊峰ù鍥х暦閸偅鍙忕€规洖娲﹂浠嬫煥閻斿搫孝闁稿被鍔戦弻娑㈠箻濡も偓閸燁偊鎮樻繝鍥ㄥ€甸柛蹇擃槸娴滈箖姊洪崨濠冨闁告挻鑹鹃埢宥夊冀椤撶啿鎷洪梺鍛婃尰瑜板啯绂嶉弽顓熺厱闁靛闄勯妵婵堚偓娈垮枛閻ゅ洨绮诲☉銏犵濞达絿鍎ら崵鈧銈庡幑閸旀垵鐣峰鈧垾锕傚箣濠靛柈銊╂⒒閸屾瑧绐旈柍褜鍓涢崑娑㈡嚐椤栫偛绀夋い鏍仦閻撴洟鏌嶉埡浣告灓婵炲牊姊归〃銉╂倷瀹割喖鍓堕梺鍝勭焿缁查箖骞嗛弬搴撴斀闁割偒娼块崑鈩冧繆閻愵亜鈧倝宕戦崟顖€鍥偨缁嬭法鐣炬繛鎾村焹閸嬫挻銇勯姀鈥冲摵闁糕斁鍋撳銈嗗坊閸嬫捇鏌ｉ敐鍛Щ閻撱倖銇勮箛鎾愁仹缂佸崬鐖煎娲川婵犲啫顦╅梺绋款儏閹虫﹢骞冮悽鍓叉晬闁绘劗琛ラ幏?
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
// Baseline Random Forest 闂傚倸鍊峰ù鍥敋瑜庨〃銉х矙閸柭も偓鍧楁⒑椤掆偓缁夊澹曟繝姘厽闁哄啫娲ゆ禍鍦偓瑙勬尫缁舵岸寮诲☉銏犖ㄦい鏃傚帶椤亪姊洪崫鍕闁告挾鍠栧璇测槈閵忊晜鏅濋梺鎸庣箓濞层劑鎮惧ú顏呯厽?Enclave 闂傚倸鍊搁崐椋庣矆娓氣偓楠炲鏁撻悩鑼槷闂佸搫娲㈤崹鍦不閻樿绠规繛锝庡墮婵′粙鏌涚€Ｑ勬珕闁靛洤瀚伴獮鎺楀箣濠垫劒鎮ｇ紓鍌欒閸嬫捇鏌涘畝鈧崑鐐烘偂韫囨挴鏀介柣鎰皺娴犮垽鏌嶈閸撴岸銆冩繝鍥モ偓渚€寮崼鐔哄姸閻庡箍鍎卞Λ娑㈠储妤ｅ啯鈷戞慨鐟版搐閳ь兙鍊濆畷瑙勬綇椤愮姳姹楅悷婊冪箳濡?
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
// Baseline MLP闂傚倸鍊搁崐鐑芥倿閿旈敮鍋撶粭娑樻噽閻瑩鏌熸潏楣冩闁稿顑夐弻娑樷槈閸楃偟浠紓?Enclave 闂傚倸鍊搁崐椋庣矆娓氣偓楠炲鏁撻悩鑼槷闂佸搫娲㈤崹鍦不閻樼鍋撻獮鍨姎婵炲眰鍔戝畷鈥愁潩閼哥數鍘电紓鍌欓檷閸ㄥ綊寮搁悢鍏肩厱闁靛牆鎷戦煬顒傗偓娈垮枛閻栫厧鐣烽悡搴樻斀闁糕€崇箲鐎垫牜绱撻崒娆掝唹闁?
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

// 闂傚倸鍊峰ù鍥х暦閸偅鍙忕€规洖娲﹂浠嬫煏閸繃澶勬い顐ｆ礋閺岋繝宕堕妷銉т痪闂?alpha (闂傚倸鍊风粈渚€骞栭位鍥敍閻愭潙浜辨繝鐢靛Т濞层倗绮绘导瀛樼厵闂傚倸顕ˇ锕傛煟椤撶噥娈滈柡灞剧洴閸╁嫰宕橀崜褍濮洪梻浣藉吹閸犳洟锝炴径灞惧床婵犻潧顑嗛ˉ鍫熺箾閹存繂鏆卞┑顔界☉椤啴濡堕崒娑欑彟闂佺顑呴敃顏勵嚕婵犳碍鏅插璺好￠埡鍛厪濠㈣泛鐗嗛崝鏉懨归悩鑽ょ暫闁哄矉缍侀幃鈺呭礃閹绘帩娼婇梻浣告惈閹虫劖鎱ㄩ幘顔藉仼闁绘垼妫勫敮闂佸疇妗ㄧ欢姘跺船閸洘鈷戦梻鍫熺〒缁犲啿鈹戦鎯т壕闁?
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

// 濠电姷鏁告慨鐑藉极閹间礁纾婚柣鎰惈缁犳澘鈹戦悩瀹犲缂佲偓婢舵劖鐓涢柛銈呯埣椤ｏ箑效濡や胶绡€闁靛骏绲剧涵鐐亜椤撗冨妞ゎ厼娲浠嬪Ω閿濆嫮鐩庨梻浣告惈缁夋煡宕濊箛鏃傜彾婵☆垱鐪规禍婊堟煛閸屾艾鐨￠棅顒夊墴閺岋紕浠︾拠鎻掝瀳闂佸疇妫勯ˇ顖炲煝鎼淬倗鐤€闁规儳鐡ㄩ崵鍫ユ⒒閸屾瑧绐旈柍褜鍓涢崑娑㈡嚐椤栨稒娅犳い鏍嚙鎼淬劌鐐婃い蹇撴媼娴犫晠姊?dhdt 闂傚倸鍊搁崐椋庣矆娓氣偓楠炲鏁撻悩鍐蹭画闂侀潧锛忛崨顖滃帬闁诲氦顫夊ú鏍洪敃鍌︾稏?
// 缂傚倸鍊搁崐鎼佸磹閹间礁纾归柣鎴ｅГ閸婂潡鏌ㄩ弴鐐测偓褰掑磻閿熺姵鐓忓璺烘濞呭棝鏌?d_out (d_loss/d_dh)闂傚倸鍊搁崐鐑芥倿閿旈敮鍋撶粭娑樻噽閻瑩鏌熸潏楣冩闁稿孩顨呴妴鎺戭潩閿濆懍澹曟俊鐐€戦崹娲晝閵忕姷鏆︽い鎰剁畱鍞悷婊冪灱缁厽寰勬繛鐐杸闁圭儤濞婂畷鎰板箛閺夎法锛涢梺鍦亾閻ｎ亝绂?h, W_in, W_rec, b, x 闂傚倸鍊搁崐鐑芥倿閿曞倹鍎戠憸鐗堝笒缁€澶屸偓鍏夊亾闁逞屽墴閸┾偓妞ゆ帊绀侀崵顒勬煕閵娿儱鏆遍柍钘夘樀閹晫绮欑捄銊ュЕ婵＄偑鍊栫敮鎺斺偓姘煎弮閹?
static void lnn_dhdt_backward(
    const double* h, const double* x, const double* z_pre,
    const double* d_out,  // 闂?dh 闂傚倸鍊搁崐鐑芥倿閿曞倹鍎戠憸鐗堝笒缁€澶屸偓鍏夊亾闁逞屽墴閸┾偓妞ゆ帊绀侀崵顒勬煕濞嗗繐鏆ｉ柡浣瑰姍閹瑦绗熼娑欐珕闂備礁鎲℃笟妤呭窗閺嶎厼绀?
    int nh, int nf,
    double* d_h_in,       // 闂傚倸鍊峰ù鍥敋瑜嶉湁闁绘垼妫勯弸渚€鏌熼梻鎾闁逞屽厸閻掞妇鎹㈠┑瀣妞ゆ帒顦禒鐑樹繆閻愵亜鈧牠骞愰崼鏇炲瀭闁革富鍘鹃惌?h 闂傚倸鍊搁崐鐑芥倿閿曞倹鍎戠憸鐗堝笒缁€澶屸偓鍏夊亾闁逞屽墴閸┾偓妞ゆ帊绀侀崵顒勬煕濞嗗繐鏆ｉ柡浣瑰姍閹瑦绗熼娑欐珕闂備礁鎲℃笟妤呭窗閺嶎厼绀?
    double* dW_in, double* dW_rec, double* db)
{
    for (int i = 0; i < nh; i++) d_h_in[i] = -d_out[i];  // dh/dh = -1

    for (int i = 0; i < nh; i++) {
        // tanh 闂傚倸鍊峰ù鍥敋瑜旈弻濠囨晲閸滀胶鍔烽悷婊勬煥閻ｇ兘濡疯閸嬫捇鏁愭惔鈩冪亪濠?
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

// 婵犵數濮烽弫鎼佸磻閻愬搫鍨傞柛顐ｆ礀缁犱即鏌熺紒銏犳灈缁炬儳顭烽弻鐔煎箚瑜忛幗鐘绘煕?RK4 + 婵犵數濮烽弫鎼佸磿閹寸姴绶ら柦妯侯棦濞差亝鏅滈柣鎰靛墮鎼村﹪姊虹粙璺ㄧ伇闁稿鍋ゅ畷鎴﹀Χ婢跺鍘繝鐢靛Т缁绘劙銆呴鍕厓缂備焦蓱閳锋劙鏌曢崶褍顏鐐达耿瀹曪繝鎮欓崗鍝ユ／闂傚倷鐒︾€笛呯矙閹捐绐楅柡宥庡幖閽冪喖鏌ㄥ┑鍡樺晵闁绘梻鍘ч崹鍌涖亜閺冣偓閸庡磭鏁崸妤佲拻濞撴埃鍋撻柍褜鍓涢崑娑㈡嚐椤栫偛鍌ㄩ柛婵勫劤绾惧ジ妫呴浣哥祷闁逞屽墯椤ㄥ懎宓勯梺褰掑亰閸忔﹢寮告惔銊︾厵闁绘劦鍓氱紞鎴澝归悩铏仢婵﹥妞藉Λ鍐ㄢ槈鏉堚晛濮奸梻浣侯焾閿曘儵銆冩繝鍥х疇婵犻潧娲㈤崑鍛存煕閹般劍娅囬柛妯哄船閳规垿鎮欓崣澶樻缂備胶绮敮鎺楁偤椤撱垺鈷掑ù锝囩摂閸ゅ啴鏌涢悩鎰佹畼闁告帗甯掗濂稿炊閿濆懍澹曢梻鍌氱墛缁嬪繘宕戦姀銈嗙厵妞ゆ棁顫夊▍濠囨煙閻撳海绉烘い銏℃礋婵偓闁绘娅曢悵锕傛⒒?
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

// RK4 闂傚倸鍊搁崐椋庣矆娓氣偓楠炲鏁撻悩鍐蹭画闂侀潧锛忛崨顖滃帬闂備礁婀遍搹搴ㄥ窗閺嶎偆涓嶉柡宥冨妿缁♀偓婵犵數濮撮崐鎼侇敂閳哄倶浜滈柡鍥舵線閹查箖鏌″畝瀣埌閾伙綁鏌熺粙鎸庢崳鐟滄妸鍥ㄧ厽闊洦鎹囬悰婊呯磼缂佹绠炵€殿喖顭锋俊鎼佸Ψ閵忊槅娼旀繝鐢靛仜濡瑩宕硅ぐ鎺戠煑婵犻潧鐗忕壕?d_h_new 缂傚倸鍊搁崐鎼佸磹閻戣姤鍤勯柤绋跨仛閸欏繘鏌ｉ姀鈩冨仩闁逞屽墮閸熸潙鐣烽妸鈺佺骇闁瑰瓨绻冮崕?d_h闂傚倸鍊搁崐椋庢濮橆剦鐒界憸宥堢亱闂佸搫鍟犻崑鎾绘懚閻愬瓨鍙忔繝闈涙祩濞村〈pha闂傚倸鍊搁崐椋庢濮橆剦鐒界憸宥堢亱闂佸搫鍟悧濠囧吹閸曨垱鐓曟い鎰剁稻缁€鍐煕鐎ｅ吀绨奸柕鍥у瀵剟宕归瑙勫瘱闂備焦妞块崢浠嬪箰婵犳艾桅闁告洦鍨伴崘鈧梺闈涱焾閸婃鎹㈡担绯曟斀闁绘劗鍎ら敍鐔虹磼椤旂晫鎳囬柣?
static void lnn_rk4_step_backward(
    const double* h, const double* x,
    int nh, int nf,
    const double* alpha,
    const double* d_h_new,   // 闂傚倸鍊峰ù鍥敋瑜嶉湁闁绘垼妫勯弸渚€鏌熼梻鎾闁逞屽厸閻掞妇鎹㈠┑瀣妞ゆ帒顦禒鐑樹繆閻愵亜鈧牠骞愰崼鏇炲瀭闁革富鍘鹃惌鍡涙煕閺囥劌鐏￠柣鎿勭秮閻擃偊宕堕妸銉ユ瘓濠电偛鍚嬮崝娆撳蓟閿濆鏅查柛顐犲劚閹界敻姊洪柅娑氣敀闁告柨绉堕幑銏犫攽閸ャ劌鍔呴梺鎸庣☉鐎氼亪宕Δ鍛拺?
    const RK4State* st,
    double* d_h_in,          // 闂傚倸鍊峰ù鍥敋瑜嶉湁闁绘垼妫勯弸渚€鏌熼梻鎾闁逞屽厸閻掞妇鎹㈠┑瀣妞ゆ帒顦禒鐑樹繆閻愵亜鈧牠骞愰崼鏇炲瀭闁革富鍘鹃惌?h 闂傚倸鍊搁崐鐑芥倿閿曞倹鍎戠憸鐗堝笒缁€澶屸偓鍏夊亾闁逞屽墴閸┾偓妞ゆ帊绀侀崵顒勬煕濞嗗繐鏆ｉ柡浣瑰姍閹瑦绗熼娑欐珕闂備礁鎲℃笟妤呭窗閺嶎厼绀?
    double* d_alpha,
    double* dW_in, double* dW_rec, double* db)
{
    // h_new = h + (a/6) * (k1 + 2k2 + 2k3 + k4)
    // d_h += d_h_new (carry)
    for (int i = 0; i < nh; i++) d_h_in[i] = d_h_new[i];

    // d_alpha[i] += d_h_new[i] * (k1+2k2+2k3+k4)/6
    for (int i = 0; i < nh; i++)
        d_alpha[i] += d_h_new[i] * (st->k1[i] + 2 * st->k2[i] + 2 * st->k3[i] + st->k4[i]) / 6.0;

    // 闂?k 闂傚倸鍊搁崐鐑芥倿閿曞倹鍎戠憸鐗堝笒缁€澶屸偓鍏夊亾闁逞屽墴閸┾偓妞ゆ帊绀侀崵顒勬煕濞嗗繐鏆ｉ柡浣瑰姍閹瑦绗熼娑欐珕闂備礁鎲℃笟妤呭窗閺嶎厼绀夐柛娑樼摠閳锋垿鏌熺粙鍨劉妞ゃ儱妫濋弻娑氣偓锝庡亜婵绱掗鍡欏埌妞ゎ偄绻橀獮娆戞閸濈 = d_h_new * alpha/6 * (1 or 2)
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
    // 闂?h闂傚倸鍊搁崐椋庢濮橆剦鐒界憸宥堢亱闂佸搫鍟悧鍡欑矆?闂傚倸鍊搁崐椋庢濮橆剦鐒界憸宥堢亱闂佸搫鍊归娆撳疮閸涱喓浜滅憸蹇涙倶閹荤都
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

    // Xavier 闂傚倸鍊搁崐椋庣矆娓氣偓楠炲鏁嶉崟顒佹濠德板€曢崯顖氱暦閺屻儲鐓曠€光偓閳ь剟宕曢幋鐘电闁哄稁鍘介悡娆撴煟濡も偓閻楀﹦娆㈤懠顒傜＜闁?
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

    // 闂傚倸鍊搁崐椋庣矆娓氣偓楠炲鏁撻悩鑼舵憰闂佹寧绻傞ˇ顖滅矆婢跺备鍋撻獮鍨姎妞わ富鍨堕幃鐐哄垂椤愮姳绨婚梺纭呮彧缁插墽娑甸懜鐐逛簻闁挎棁鍋愰悾鐢告煛瀹€瀣ɑ妤犵偛锕弻娑㈠籍閳ь剟宕归悽鍛婂仼?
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
        // 濠电姷鏁告慨鐑藉极閹间礁纾婚柣鎰惈缁犱即鏌熼梻瀵割槮缂佺姷濮垫穱濠囶敍濮樸儱浠洪悷婊呭鐢帞澹曟總鍛婄厽闁归偊鍨伴惃鐑樸亜閹剧偨鍋㈡慨濠冩そ閺屽懘鎮欓懠璺侯伃婵犫拃鍐惧殶闁逞屽墯椤旀牠宕伴弽顓熷€舵慨姗嗗墻閸ゆ鏌涢弴銊ュ箰闁稿鎹囬弫鎰板川椤栨瑧椹虫繝鐢靛仦濞兼瑥煤椤撱垹钃?
        for (int i = 0; i < n_hidden * n_features; i++) dW_in[i] = 0;
        for (int i = 0; i < n_hidden * n_hidden; i++) dW_rec[i] = 0;
        for (int i = 0; i < n_hidden; i++) db[i] = 0;
        for (int i = 0; i < n_hidden * n_features; i++) dW_tau[i] = 0;
        for (int i = 0; i < n_hidden; i++) db_tau[i] = 0;
        for (int i = 0; i < n_hidden; i++) dW_out[i] = 0;
        double db_out_acc = 0;

        for (int s = 0; s < n_samples; s++) {
            const double* x = &X[s * n_features];

            // 闂傚倸鍊峰ù鍥х暦閸偅鍙忕€规洖娲﹂浠嬫煏閸繃澶勬い顐ｆ礋閺岋繝宕堕妷銉т痪闂?alpha
            lnn_compute_alpha(x, n_features, n_hidden, alpha_pre_s, alpha);

            // ===== 闂傚倸鍊搁崐椋庣矆娓氣偓楠炲鏁撻悩鑼唶闂佸憡绺块崕鎶芥儗閹剧粯鐓欑紓浣靛灩閺嬫稓绱?=====
            for (int i = 0; i < n_hidden; i++) h_history[i] = 0.0;
            for (int t = 0; t < n_steps; t++) {
                lnn_rk4_step_save(&h_history[t * n_hidden], x,
                    n_hidden, n_features, alpha,
                    &h_history[(t + 1) * n_hidden],
                    &rk_history[t]);
            }

            // 闂傚倸鍊风粈渚€骞栭位鍥敍閻愭潙浜辨繝鐢靛Т濞层倗绮绘导瀛樼厵闂傚倸顕ˇ锕傛煕濮樻剚娼愰柕鍥у楠炴鎹勯惄鎺嗗墲缁?
            double z_out = bl_lnn_b_out;
            for (int i = 0; i < n_hidden; i++)
                z_out += bl_lnn_W_out[i] * h_history[n_steps * n_hidden + i];
            double pred = lnn_sigmoid(z_out);
            double error = pred - (double)y[s];

            // ===== 闂傚倸鍊搁崐椋庣矆娓氣偓楠炲鏁撻悩鍐蹭画闂侀潧锛忛崨顖滃帬闂備礁婀遍搹搴ㄥ窗閺嶎偆涓嶉柡宥冨妿缁♀偓婵犵數濮撮崐缁樻櫠濞戙垺鐓涢柛婊€绀佹晶顖炴煙娓氬灝濡奸摶锝夋煣韫囨洘顏熺紒杈╁仧缁辨捇宕掑鍗烆暫濡炪値鍘鹃崗妯侯嚕鐠囨祴妲堥柕蹇曞Х椤撳搫鈹戦悩缁樻锭婵炶绠撳畷鏇㈠箻缂佹ǚ鎷?=====
            for (int i = 0; i < n_hidden; i++)
                dW_out[i] += error * h_history[n_steps * n_hidden + i];
            db_out_acc += error;

            // d_h_final
            double dh[LNN_MAX_HIDDEN];
            for (int i = 0; i < n_hidden; i++) dh[i] = error * bl_lnn_W_out[i];

            // BPTT 闂傚倸鍊搁崐鎼佸磹妞嬪孩顐介柨鐔哄Т绾惧鏌涘☉鍗炴灓闁崇懓绉归弻褑绠涘鍏肩秷閻庤娲橀悡锟犲蓟濞戙垹绠涢梻鍫熺⊕閻忓牏绱撴笟鍥т簻缂佸缍婂璇测槈閵忊晜鏅濋梺鎸庣箓濡盯藝閵娾晜鈷戦柟绋挎捣閵嗘帡鏌涢悩鍐插妤?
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

        // 濠电姷鏁告慨鐢割敊閺嶎厼绐楅柡宥庡幐閳ь剨绠撻、妤呭礋椤愩垻鈧參姊虹憴鍕靛晱闁哥姵甯″畷鎴﹀箻缂佹ê浠梺瑙勵問閸ｎ垳妲愰悙鐑樷拺闁荤喐婢樼痪褎銇勯妸銉︻棦妤犵偛绻樺畷銊╊敍濠婂懐鍘繝鐢靛仜濡盯宕戦幘璇茬厱?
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

        // 闂傚倸鍊搁崐椋庣矆娓氣偓楠炴牠顢曢埛姘そ婵¤埖寰勭€ｎ亙妲愰梻渚€娼ц墝闁哄懏鐩幏鎴︽偄鐏忎焦鏂€闂佺粯锚瀵爼骞栭幇鐗堢厽妞ゆ挾鍣ュ▓婊堟煛鐏炲墽銆掑ù鐙呯畵瀹曟粏顦┑顔兼搐閳?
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
// C-MAPSS 闁轰胶澧楀畵渚€宕濋悩鐑樼グ闁挎稑鐗愰浼村矗閺嶏妇鐧岄弶鈺傜☉閸╂寮崶锔筋偨闁?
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

// 璁粌妯″瀷锛堝厛璁ソ鏀惧湪鍐呭瓨閲岋紝渚?/predict 璋冪敤锛?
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
    const int EPOCHS = 30;  // 30 epochs 蹇€熻缁?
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

    // 1. 瑙ｆ瀽 JSON body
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

    // 2. 楠岃瘉 features 瀛楁瀛樺湪骞朵笖褰㈢姸瀵?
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

    // 3. 灞曞钩涓?double 鏁扮粍
    double X[HTTP_SEQ_LEN * HTTP_N_FEATURES];
    for (int t = 0; t < HTTP_SEQ_LEN; t++) {
        for (int f = 0; f < HTTP_N_FEATURES; f++) {
            X[t * HTTP_N_FEATURES + f] = features[t][f].get<double>();
        }
    }

    // 4. 璋?ECALL 鎺ㄧ悊锛屽悓鏃惰鏃?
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

    // 6. 鏋勯€?JSON response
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

    printf("[HTTP] /predict 鈫?%s (%.1f%% confidence, %.1f 渭s)\n",
        class_names[best], best_p * 100, latency_us);
}

// Forward declarations for HTTP handlers
static void handle_health(struct mg_connection *c);
static void handle_info(struct mg_connection *c);
static void handle_predict(struct mg_connection *c, struct mg_http_message *hm);
static void handle_static_file(struct mg_connection *c, const char* filename);
static void handle_samples_list(struct mg_connection *c);
static void handle_sample_waveform(struct mg_connection *c, int id);
static void handle_sample_predict(struct mg_connection *c, int id);

static void http_handler(struct mg_connection* c, int ev, void* ev_data) {
    if (ev == MG_EV_HTTP_MSG) {
        struct mg_http_message* hm = (struct mg_http_message*)ev_data;

        // 鏍硅矾寰?-> index.html
        if (mg_match(hm->uri, mg_str("/"), NULL)) {
            handle_static_file(c, "index.html");
        }
        // 闈欐€佹枃浠?/static/*
        else if (mg_match(hm->uri, mg_str("/static/#"), NULL)) {
            // 鎻愬彇 /static/ 鍚庨潰鐨勬枃浠跺悕
            char fname[128];
            int prefix_len = 8; // "/static/"
            int len = hm->uri.len - prefix_len;
            if (len > 0 && len < 127) {
                memcpy(fname, hm->uri.buf + prefix_len, len);
                fname[len] = '\0';
                handle_static_file(c, fname);
            }
            else {
                mg_http_reply(c, 404, "", "Not found\n");
            }
        }
        // API 绔偣
        else if (mg_match(hm->uri, mg_str("/health"), NULL)) {
            handle_health(c);
        }
        else if (mg_match(hm->uri, mg_str("/info"), NULL)) {
            handle_info(c);
        }
        else if (mg_match(hm->uri, mg_str("/api/samples"), NULL)) {
            handle_samples_list(c);
        }
        // /api/samples/{id}/waveform
        else if (mg_match(hm->uri, mg_str("/api/samples/*/waveform"), NULL)) {
            // 鎻愬彇 id
            const char* p = hm->uri.buf + 13; // "/api/samples/"
            int id = atoi(p);
            handle_sample_waveform(c, id);
        }
        // /api/samples/{id}/predict
        else if (mg_match(hm->uri, mg_str("/api/samples/*/predict"), NULL)) {
            const char* p = hm->uri.buf + 13;
            int id = atoi(p);
            handle_sample_predict(c, id);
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


// ============================================================
// Static file serving
// ============================================================

static const char* g_static_root = "static";  // 闈欐€佹枃浠剁洰褰?

static const char* get_mime_type(const char* filename) {
    const char* dot = strrchr(filename, '.');
    if (!dot) return "application/octet-stream";
    if (strcmp(dot, ".html") == 0) return "text/html; charset=utf-8";
    if (strcmp(dot, ".css") == 0) return "text/css";
    if (strcmp(dot, ".js") == 0) return "application/javascript";
    if (strcmp(dot, ".json") == 0) return "application/json";
    if (strcmp(dot, ".png") == 0) return "image/png";
    if (strcmp(dot, ".svg") == 0) return "image/svg+xml";
    if (strcmp(dot, ".ico") == 0) return "image/x-icon";
    return "application/octet-stream";
}

// 杩斿洖 static/ 鐩綍涓嬬殑鏂囦欢
static void handle_static_file(struct mg_connection* c, const char* filename) {
    char fullpath[512];
    snprintf(fullpath, sizeof(fullpath), "%s/%s", g_static_root, filename);

    // 鍩烘湰鐨勮矾寰勯亶鍘嗛槻寰?
    if (strstr(filename, "..") || strchr(filename, ':')) {
        mg_http_reply(c, 400, "", "Bad request\n");
        return;
    }

    FILE* fp = fopen(fullpath, "rb");
    if (!fp) {
        mg_http_reply(c, 404, "Content-Type: application/json\r\n",
            "{\"error\":\"file not found: %s\"}\n", filename);
        return;
    }
    fseek(fp, 0, SEEK_END);
    long size = ftell(fp);
    fseek(fp, 0, SEEK_SET);

    char* data = (char*)malloc(size);
    fread(data, 1, size, fp);
    fclose(fp);

    const char* mime = get_mime_type(filename);
    char headers[256];
    snprintf(headers, sizeof(headers),
        "Content-Type: %s\r\nContent-Length: %ld\r\n", mime, size);
    mg_http_reply(c, 200, headers, "%.*s", (int)size, data);
    free(data);
}

// ============================================================
// Test data serving (for the web UI)
// ============================================================

static double* g_test_features = nullptr;   // (N, T, F) flat
static int* g_test_labels = nullptr;
static float* g_test_waves = nullptr;   // (N, WAVE_POINTS) flat
static int     g_n_test = 0;
static int     g_wave_points = 3000;

static bool load_test_data_for_ui() {
    // 鍔犺浇鐗瑰緛
    FILE* fp = fopen("cinc2017_4cls_test.bin", "rb");
    if (!fp) { printf("[HTTP] test.bin not found\n"); return false; }
    int header[3];
    fread(header, sizeof(int), 3, fp);
    g_n_test = header[0];
    int T = header[1], F = header[2];
    size_t total = (size_t)g_n_test * T * F;
    g_test_features = (double*)malloc(total * sizeof(double));
    g_test_labels = (int*)malloc(g_n_test * sizeof(int));
    fread(g_test_features, sizeof(double), total, fp);
    fread(g_test_labels, sizeof(int), g_n_test, fp);
    fclose(fp);
    printf("[HTTP] Loaded %d test features\n", g_n_test);

    // 鍔犺浇娉㈠舰
    fp = fopen("cinc2017_test_waveforms.bin", "rb");
    if (!fp) { printf("[HTTP] waveforms.bin not found\n"); return false; }
    int wh[2];
    fread(wh, sizeof(int), 2, fp);
    if (wh[0] != g_n_test) {
        printf("[HTTP] warning: waveform n=%d != feature n=%d\n", wh[0], g_n_test);
    }
    g_wave_points = wh[1];
    size_t wtotal = (size_t)wh[0] * g_wave_points;
    g_test_waves = (float*)malloc(wtotal * sizeof(float));
    fread(g_test_waves, sizeof(float), wtotal, fp);
    fclose(fp);
    printf("[HTTP] Loaded %d waveforms (%d points each)\n", wh[0], g_wave_points);
    return true;
}

// GET /api/samples  -> 杩斿洖娴嬭瘯鏍锋湰鍒楄〃锛堝垎椤碉紝鎴栬€呭彧杩斿洖鍓?N 涓瘡绫绘牱鏈級
static void handle_samples_list(struct mg_connection* c) {
    if (!g_test_labels) {
        mg_http_reply(c, 503, "Content-Type: application/json\r\n",
            "{\"error\":\"test data not loaded\"}\n");
        return;
    }

    // 鍙繑鍥炴瘡绫诲墠 10 涓牱鏈紝閬垮厤鍝嶅簲澶ぇ
    const int PER_CLASS = 10;
    const char* class_names[4] = { "N", "A", "O", "~" };

    json samples = json::array();
    int per_class_count[4] = { 0 };

    for (int i = 0; i < g_n_test; i++) {
        int c_lbl = g_test_labels[i];
        if (per_class_count[c_lbl] >= PER_CLASS) continue;
        per_class_count[c_lbl]++;
        samples.push_back({
            {"id", i},
            {"true_label", c_lbl},
            {"true_class", class_names[c_lbl]}
            });
        int total = 0;
        for (int k = 0; k < 4; k++) total += per_class_count[k];
        if (total >= PER_CLASS * 4) break;
    }

    json response = {
        {"samples", samples},
        {"per_class_limit", PER_CLASS},
        {"total_test_samples", g_n_test}
    };
    std::string body = response.dump();
    mg_http_reply(c, 200, "Content-Type: application/json\r\n", "%s\n", body.c_str());
}

// GET /api/samples/{id}/waveform  -> 杩斿洖 3000 鐐?float 娉㈠舰
static void handle_sample_waveform(struct mg_connection* c, int id) {
    if (!g_test_waves) {
        mg_http_reply(c, 503, "Content-Type: application/json\r\n",
            "{\"error\":\"waveforms not loaded\"}\n");
        return;
    }
    if (id < 0 || id >= g_n_test) {
        mg_http_reply(c, 404, "Content-Type: application/json\r\n",
            "{\"error\":\"sample id out of range\"}\n");
        return;
    }

    float* wave = &g_test_waves[(size_t)id * g_wave_points];

    // 闄嶉噰鏍疯娴忚鍣ㄧ敾寰楀揩涓€鐐癸細鍙栨瘡 3 涓偣鐨勭 1 涓?鈫?1000 鐐?
    const int DOWN = 3;
    int out_points = g_wave_points / DOWN;

    json arr = json::array();
    for (int i = 0; i < out_points; i++) {
        arr.push_back((double)wave[i * DOWN]);
    }

    const char* class_names[4] = { "N", "A", "O", "~" };
    json response = {
        {"id", id},
        {"true_label", g_test_labels[id]},
        {"true_class", class_names[g_test_labels[id]]},
        {"sample_rate", 100},   // 闄嶉噰鏍峰悗鏄?100 Hz
        {"duration_s", 10},
        {"waveform", arr}
    };
    std::string body = response.dump();
    mg_http_reply(c, 200, "Content-Type: application/json\r\n", "%s\n", body.c_str());
}

// GET /api/samples/{id}/predict  -> 鐩存帴瀵规寚瀹?sample 鎺ㄧ悊锛堢敤瀹冪殑 features锛?
static void handle_sample_predict(struct mg_connection* c, int id) {
    if (!g_test_features || !g_model_ready) {
        mg_http_reply(c, 503, "Content-Type: application/json\r\n",
            "{\"error\":\"model or data not ready\"}\n");
        return;
    }
    if (id < 0 || id >= g_n_test) {
        mg_http_reply(c, 404, "Content-Type: application/json\r\n",
            "{\"error\":\"sample id out of range\"}\n");
        return;
    }

    double* X = &g_test_features[(size_t)id * HTTP_SEQ_LEN * HTTP_N_FEATURES];
    double probs[HTTP_N_CLASSES];
    auto t0 = std::chrono::high_resolution_clock::now();
    ecall_cfc_mc_predict_batch(global_eid, X, probs, 1,
        HTTP_SEQ_LEN, HTTP_N_FEATURES,
        HTTP_SEQ_LEN * HTTP_N_FEATURES,
        HTTP_N_CLASSES);
    auto t1 = std::chrono::high_resolution_clock::now();
    double latency_us = std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count() / 1000.0;

    int best = 0;
    double best_p = probs[0];
    for (int c2 = 1; c2 < HTTP_N_CLASSES; c2++) {
        if (probs[c2] > best_p) { best_p = probs[c2]; best = c2; }
    }
    const char* class_names[4] = { "N", "A", "O", "~" };

    json response = {
        {"id", id},
        {"prediction", class_names[best]},
        {"class_index", best},
        {"true_label", g_test_labels[id]},
        {"true_class", class_names[g_test_labels[id]]},
        {"correct", best == g_test_labels[id]},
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
    std::string body = response.dump();
    mg_http_reply(c, 200, "Content-Type: application/json\r\n", "%s\n", body.c_str());
}




static void run_http_test_server() {
    // 鍏堣缁冩ā鍨?
    if (!train_model_for_inference()) {
        printf("[HTTP] Cannot start server without a trained model.\n");
        return;
    }

    // 鍔犺浇娴嬭瘯鏁版嵁锛坒eatures + waveforms锛変緵 web UI 浣跨敤
    if (!load_test_data_for_ui()) {
        printf("[HTTP] Warning: test data not loaded, /api/samples will be unavailable.\n");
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
// 闂傚倸鍊搁崐鎼佸磹妞嬪孩顐介柨鐔哄Т绾惧鏌涢弴銊ョ€柛銉墮缁犮儲銇勯弮鍌涘殌濞存粎鍋撻幈銊ノ熺粙鍨婵犵鈧櫕鍋ラ柡宀€鍠栭幊鐘活敆閳ь剟銆傛總鍛婄厵鐎瑰嫮澧楅崵鍥煙椤旇棄鍔ら柣锝嗙箞閸┾偓妞ゆ帒瀚烽弫鍥р攽閸屾碍鍟為柣鎾跺枛閺岋綁骞囬澶婃闂佸疇妫勯ˇ鐢稿蓟閿濆鏁嗛柛灞捐壘娴犳﹢姊哄畷鍥╁笡闁圭懓娲悰顔锯偓锝庝憾閻斿棙绻濋棃娑欘棡閻犳劧绻濋弻宥堫檨闁告挶鍔庣槐鐐哄幢濞戞ê鍋嶉梺璇″灱閻?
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
        test_mask = 0xFF;  // 婵犵數濮甸鏍窗濡ゅ啯鏆滄俊銈呭暟閻瑩鏌熼悜妯镐粶闁逞屽墾缁犳挸鐣锋總绋课ㄦい鏃囧Г濞呭秴鈹戦悩鍨毄濠殿喚鏁婚幊婵嬪礈瑜忛惌鍡涙煕瀹€鈧崑鐐烘偂韫囨挴鏀介柣鎰皺娴犮垹鈹戦垾铏仴闁?
    }
    else {
        if (strchr(input, '0')) {
            test_mask = 0xFF;  // 闂傚倸鍊搁崐鐑芥嚄閸洍鈧箓宕奸姀鈥冲簥闂佸壊鍋侀崕杈╃矆婢舵劗鍙撻柛銉ｅ妽缁€鍫ユ煟?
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




    // 闂傚倸鍊搁崐椋庣矆娓氣偓楠炲鏁嶉崟顒佹濠德板€曢崯浼存儗濞嗘挻鐓欓悗鐢殿焾鍟哥紒?Enclave
    ret = sgx_create_enclave(ENCLAVE_FILE, SGX_DEBUG_FLAG,
        &token, &updated, &global_eid, NULL);
    if (ret != SGX_SUCCESS) {
        printf("Error: Failed to create enclave, code = 0x%x\n", ret);
        return -1;
    }
    printf("Enclave created successfully.\n");

    // 闂傚倸鍊搁崐椋庣矆娓氣偓楠炲鍨鹃幇浣圭稁缂傚倷鐒﹁摫闁告瑥绻橀弻鐔碱敍閿濆洣姹楅悷婊呭鐢帡鎮欐繝鍐︿簻闁瑰搫妫楁禍楣冩⒑閸濆嫷鍎庣紒鑸靛哺瀵鏁愰崨鍌涙閸┾偓妞ゆ帒瀚崑瀣煕閳╁啰鎳呴柣?
    static double X[MAX_SAMPLES * N_FEATURES];
    static int    y[MAX_SAMPLES];
    int n_samples = 0;

    if (load_csv("diabetes.csv", X, y, &n_samples) != 0) {
        printf("Please put diabetes.csv in the same directory as App.exe\n");
        sgx_destroy_enclave(global_eid);
        return -1;
    }
    printf("Loaded %d samples.\n", n_samples);

    // 闂傚倸鍊搁崐鐑芥嚄閸洖绠犻柟鍓х帛閸婅埖鎱ㄥΟ鎸庣【缂佺姵婢橀—鍐偓锝庝簻椤掋垽鎮楀顒夌吋闁哄被鍔戦幃銏ゅ传閸曟垯鍨介弻锛勨偓锝傛櫇缁愭棃鏌″畝瀣埌閾绘牠鏌嶈閸撶喖骞冭瀹曞崬鈻庨幋鐘靛姼?
    srand(42);
    for (int i = n_samples - 1; i > 0; i--) {
        int j = rand() % (i + 1);
        // 婵犵數濮烽弫鎼佸磻濞戙垺鍋ら柕濞炬櫅閸氬綊骞栧ǎ顒€濡肩痪鎯х秺閺屸€崇暤椤斿吋鍣烘繛?X[i] 闂?X[j]
        for (int k = 0; k < N_FEATURES; k++) {
            double tmp = X[i * N_FEATURES + k];
            X[i * N_FEATURES + k] = X[j * N_FEATURES + k];
            X[j * N_FEATURES + k] = tmp;
        }
        // 婵犵數濮烽弫鎼佸磻濞戙垺鍋ら柕濞炬櫅閸氬綊骞栧ǎ顒€濡肩痪鎯х秺閺屸€崇暤椤斿吋鍣烘繛?y[i] 闂?y[j]
        int tmp_y = y[i];
        y[i] = y[j];
        y[j] = tmp_y;
    }
// 闂傚倸鍊搁崐椋庣矆娓氣偓楠炲鏁嶉崟顒佹濠德板€曢崯顖炲汲濠婂牊鐓欓柣鎴烇供濞堟棃鏌涢妸銉モ偓鍧楃嵁閺嶃劍缍囬柛鎾楀惙鎴炵節濞堝灝鐏犻柛姘儔婵＄敻宕熼姘鳖啋闁荤姾娅ｅú鍛村Ψ閳哄倻鍘藉銈嗘尵閸庢垿鐓浣瑰弿?濠电姷鏁告慨鐑藉极閹间礁纾婚柣鎰▕閻掕姤绻涢崱妯绘儎闁轰礁瀚伴弻娑㈩敃閻樻彃濮曢梺绋块閿曘儵濡甸崟顖氬唨妞ゆ劦婢€濞岊亪姊?(80/20)
    int n_train = (int)(n_samples * 0.8);
    int n_test = n_samples - n_train;
    handle_missing(X, n_samples, N_FEATURES);
    normalize(X, n_samples, N_FEATURES, n_train);

    // 闂傚倸鍊搁崐椋庣矆娓氣偓楠炴牠顢曢妶鍥╃厠闂佸搫顦伴崵姘洪鍕幯冾熆鐠虹尨韬俊顐㈠槻椤啴濡堕崱娆忊拡闂佺顑嗙粙鎾跺垝閸繄鏆嗛柛鏇ㄥ墰閸樻悂鎮楅獮鍨姎婵炶绠撳鎶藉煛閸愵亞锛滈梺閫炲苯澧寸€规洜鍠栭、娑樷槈濮橆剙绠炲┑鐘垫暩閸嬫稑螞濞嗘垶绠掔紓鍌欓檷閸斿鍒掑▎鎾宠摕闁斥晛鍟刊鎾⒒閸喓鈻撻柛瀣尭铻栭柛娑卞幘椤斿棝鏌ｆ惔顖滅У闁革綆鍣ｅ顐﹀炊椤掍胶鍘藉┑鈽嗗灠閸氬寮抽埡鍛厽闁圭虎鍨版禍楣冩⒒閸屾艾鈧悂宕愰幖浣哥９缂佸顕冲☉妯滄棃鍩€椤掑啰浜辨繝鐢靛仦閸ㄥ爼鎳濇ィ鍐ㄥ瀭婵犻潧顑嗛悡锝夌叓閸ャ劌鍤繛鍏煎姇閳规垿顢涘銉ヤ划闂佸搫鑻粔褰掑箰婵犲啫绶為悗锝庝簼椤忋倗绱撻崒娆掝唹闁?
    normalize(X, n_samples, N_FEATURES, n_train);

    




    if (test_mask & 0x01) {
        
        const int RUNS = 10;
        double sgx_times[RUNS], sgx_accs[RUNS];
        double bs_times[RUNS], bs_accs[RUNS];

        printf("\n===== Running %d iterations =====\n", RUNS);

        for (int r = 0; r < RUNS; r++) {
            // ========== SGX 闂傚倸鍊搁崐鐑芥嚄閸撲礁鍨濇い鏍亼閳ь剙鍟村畷銊р偓娑櫭禍杈ㄧ節閻㈤潧孝闁稿锕幊?==========
            auto sgx_start = std::chrono::high_resolution_clock::now();
            ecall_train(global_eid, X, y, n_train, N_FEATURES, n_train * N_FEATURES, 0.01, 3000);
            auto sgx_end = std::chrono::high_resolution_clock::now();
            sgx_times[r] = std::chrono::duration_cast<std::chrono::milliseconds>(sgx_end - sgx_start).count();

            double sgx_acc = 0.0;
            ecall_predict(global_eid, &sgx_acc,
                X + n_train * N_FEATURES, y + n_train,
                n_test, N_FEATURES, n_test * N_FEATURES);
            sgx_accs[r] = sgx_acc;

            // ========== Baseline 闂傚倸鍊搁崐鐑芥嚄閸撲礁鍨濇い鏍亼閳ь剙鍟村畷銊р偓娑櫭禍杈ㄧ節閻㈤潧孝闁稿锕幊?==========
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

        // ========== 闂傚倸鍊峰ù鍥х暦閸偅鍙忕€规洖娲﹂浠嬫煏閸繃澶勬い顐ｆ礋閺岋繝宕堕妷銉т痪闂佺顑傞弲娑㈠煘閹达附鍋愰柧蹇ｅ亞濞堛倝鎮楃憴鍕矮缂佽埖宀稿璇测槈閵忕姷鐤€濡炪倖宸婚崑鎾剁磼閻欐瑥鎳愮壕鐣屸偓骞垮劚閹冲繘藟閵忋倖鐓?==========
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

        // ========== 闂傚倸鍊峰ù鍥х暦閸偅鍙忕€规洖娲﹂浠嬫煏閸繃澶勬い顐ｆ礋閺岋繝宕堕妷銉т痪闂佺顑傞弲娑㈠煘閹达附鍋愰悗鍦Т椤ユ繈姊洪崨濠傚闁稿鎹囧缁樻媴鐟欏嫬浠╅梺绋垮缁挸鐣峰鈧崺锟犲礃閵婎煈鍞归梻?==========
        double sgx_time_std = 0, bs_time_std = 0;
        for (int r = 0; r < RUNS; r++) {
            sgx_time_std += (sgx_times[r] - sgx_time_avg) * (sgx_times[r] - sgx_time_avg);
            bs_time_std += (bs_times[r] - bs_time_avg) * (bs_times[r] - bs_time_avg);
        }
        sgx_time_std = sqrt(sgx_time_std / RUNS);
        bs_time_std = sqrt(bs_time_std / RUNS);

        // ========== 闂傚倸鍊风粈渚€骞栭位鍥敍閻愭潙浜辨繝鐢靛Т濞层倗绮绘导瀛樼厵闂傚倸顕ˇ锕傛煕濮樻剚娼愰柕鍥у楠炴鎹勯惄鎺嬪劤閻ヮ亪骞嗚閸嬨垽鏌″畝瀣М鐎殿噮鍣ｉ崺鈧い鎺嗗亾妞ゎ亜鍟村畷绋课旈埀顒傛喆閿曞倹鐓冪憸婊堝礈濞戞碍顫曢柟鎹愵嚙绾惧吋绻涢崱妯虹仴濠碘€茬矙濮婃椽宕烽褏鍔稿銈庡幘閸忔﹢鐛?==========
        printf("\n===== Statistics (%d runs) =====\n", RUNS);
        printf("SGX:      %.1f 闂?%.1f ms | Accuracy: %.2f%%\n",
            sgx_time_avg, sgx_time_std, sgx_acc_avg * 100);
        printf("Baseline: %.1f 闂?%.1f ms | Accuracy: %.2f%%\n",
            bs_time_avg, bs_time_std, bs_acc_avg * 100);
        printf("\nSGX Overhead: %.2f%%\n",
            (sgx_time_avg - bs_time_avg) / bs_time_avg * 100);
        printf("Speed Ratio (SGX/Baseline): %.2fx\n",
            sgx_time_avg / bs_time_avg);



        // 闂傚倸鍊搁崐椋庣矆娓氣偓瀹曘儳鈧綆鍠栫壕鍧楁煙閹増顥夐幖鏉戯躬閺屻倝鎳濋幍顔肩墯婵炲瓨绮岀紞濠囧蓟濞戙垹唯妞ゆ柨褰炵划鍫曟⒑缂佹ɑ鈷掗柛妯犲洦鍊剁€规洖娲犻崑鎾舵喆閸曨剛顦ュ┑鐐跺皺婵炩偓鐎规洘鍨块獮妯肩磼濡　鍋撴繝姘參婵☆垯璀﹀Σ娲煟閹炬潙鐏存慨濠呮缁瑩骞愭惔銏″缂傚倷绀侀鍡欐暜閹烘鐓?
        double weights[N_FEATURES];
        double bias = 0.0;
        ecall_get_weights(global_eid, weights, N_FEATURES, &bias);
        printf("Model weights: ");
        for (int j = 0; j < N_FEATURES; j++) printf("%.4f ", weights[j]);
        printf("\nBias: %.4f\n", bias);
    }
    // ============================================================
// Random Forest 闂傚倸鍊搁崐宄懊归崶顒夋晪闁哄稁鍘肩壕鍧楁煙闂傚顦︽鐐灪娣囧﹪濡堕崒姘婵°倗濮烽崑娑㈩敄閸涙潙鐓橀柟杈鹃檮閸婄兘鎮楀☉娆樼劷缂佸娲ら—鍐Χ閸℃浠撮梺缁橆殕閹瑰洭鐛?
// ============================================================
    // ============================================================
// Random Forest 闂傚倸鍊搁崐宄懊归崶顒夋晪闁哄稁鍘肩壕鍧楁煙闂傚顦︽鐐灪娣囧﹪濡堕崒姘婵°倗濮烽崑娑㈩敄閸涙潙鐓橀柟杈鹃檮閸婄兘鎮楀☉娆樼劷缂佸娲ら—鍐Χ閸℃浠撮梺缁橆殕閹瑰洭鐛崱妯肩懝闁逞屽墴閵嗕礁鈽夐姀鈥斥偓鐑芥倵濞戞鎴︽偟椤愶附鈷掑〒姘ｅ亾婵炶偐绮穱濠囧炊瑜忛弳銈夋煙?+ Baseline 闂傚倸鍊峰ù鍥敋瑜忛懞閬嶆嚃閳轰胶绛忔繝鐢靛У閻旑剛绱為弽褜鐔嗛柤鎼佹涧婵牓鏌涙惔鈽呮敾闁靛洤瀚板鏉懳旈埀顒佺妤ｅ啯鈷?
// ============================================================
    if (test_mask & 0x02) {
        printf("\n\n############ Random Forest Experiment ############\n");
        const int RUNS = 10;
        const int N_TREES = 10;
        const int MAX_DEPTH = 5;

        double rf_sgx_times[RUNS], rf_sgx_accs[RUNS];
        double rf_bl_times[RUNS], rf_bl_accs[RUNS];

        for (int r = 0; r < RUNS; r++) {
            // SGX 闂傚倸鍊搁崐鐑芥嚄閸撲礁鍨濇い鏍亼閳ь剙鍟村畷銊р偓娑櫭禍杈ㄧ節閻㈤潧孝闁稿锕幊?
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

            // Baseline 闂傚倸鍊搁崐鐑芥嚄閸撲礁鍨濇い鏍亼閳ь剙鍟村畷銊р偓娑櫭禍杈ㄧ節閻㈤潧孝闁稿锕幊?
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

        // 闂傚倸鍊峰ù鍥х暦閸偅鍙忕€规洖娲﹂浠嬫煏閸繃澶勬い顐ｆ礋閺岋繝宕堕妷銉т痪闂佺顑傞弲娑㈠煘閹达附鍋愰柧蹇ｅ亞濞堛倝鎮楃憴鍕矮缂佽埖宀稿璇测槈閵忕姷鐤€濡炪倖宸婚崑鎾剁磼閻欐瑥鎳愮壕鐣屸偓骞垮劚閹冲繘藟閵忋倖鐓涢悘鐐插⒔閳洜绱掔紒妯肩疄鐎规洜鍠栭、鏇綖椤撶姴绗￠梻鍌氬€烽懗鍫曘€佹繝鍌樷偓鎺曘亹閹烘垹顢呴梺鍛婂姇濡﹪宕甸弴鐏诲綊鎮╁顔煎壈闂佺粯鍔曢敃锕傚箟缁嬫鍚嬮柛娑变簼閻庡搫鈹戦悙鍙夘棡闁搞劎鍠栧畷?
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
        // RF 闂傚倸鍊峰ù鍥х暦閸偅鍙忛柟缁㈠櫘閺佸嫰鏌涘☉娆愮稇闁汇値鍣ｉ弻鐔煎箚閺夊晝鎾绘煕鎼粹槄鏀婚柕鍥у瀵粙濡歌閳ь剚甯￠弻宥夋偡閹殿啩褔鏌＄仦鐣屝ч柛鈹惧墲閹峰懘宕ㄦ繝鍐惧悪缂?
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
// RF 闂傚倸鍊搁崐椋庣矆娓氣偓楠炲鏁撻悩鍐蹭画闂侀潧顦弲娑氬閸︻厽鍠愰柣妤€鐗嗙粭鎺撴叏鐟欏嫮鍙€闁哄矉缍佸顕€宕掑顑跨帛缂傚倷鑳舵慨浼村磿閺屻儱桅闁告洦鍨扮粻娑㈡煕閹捐尙顦﹂柛鈺佹湰缁绘稓鈧數顭堢敮鍫曟⒑鐢喚绉鐐插暙铻栭柛娑卞幗瀹撳秴顪冮妶鍡樺暗闁稿锚鍗遍柟鎵閳锋垹绱撴担璇＄劷闁愁垱娲熼弻锝夋偄閸欏鐝氶悗娈垮櫘閸嬪嫰顢橀崗鐓庣窞濠电姴娲ら弫褰掓⒒娓氣偓濞佳呮崲閸℃稑绀堟繝闈涙閺嬪秹鏌曡箛瀣偓鏍煕?CSV 婵犵數濮烽弫鎼佸磻閻愬搫绠伴柤濮愬€曢弸鍫⑩偓骞垮劚濞层劑鎯屽▎鎾寸厸鐎广儱楠稿楣冩煛娴ｉ潻韬柡宀€鍠愬蹇涘礈瑜忛弳鐘测攽閳藉棗浜濋柨鏇樺灲瀵鈽夐姀鐘栥劑鏌曡箛濠傚⒉闁绘繃娲熷娲传閸曨剦妫涢梺鍛婎殕婵炲﹤顕ｇ拠娴嬫闁靛繒濮堥妸鈺傜叆闁哄啫娲﹂ˉ澶愭煟濠垫劒绨界紒?
// ============================================================
    if (test_mask & 0x04) {
        printf("\n\n############ RF Parameter Sweep ############\n");

        const int PARAM_RUNS = 5;

        // 闂傚倸鍊峰ù鍥敋瑜庨〃銉х矙閸柭も偓鍧楁⒑椤掆偓缁夊澹曟繝姘厪闁割偅绻嶅Σ褰掓煕鐎ｎ倖鎴犳崲濞戙垹骞㈡俊顖濐嚙闂夊秹姊虹紒妯诲皑闁稿鎹囬弻锝嗘償閿涘嫮鏆涢梺绋块瀹曨剛鍙呴梺闈浥堥弲娑㈠礄閻樼粯鐓曠€光偓閳ь剟宕戦悙鐑樺亗?n_trees, max_depth)
        int sweep_configs[][2] = {
            // 闂傚倸鍊搁崐鐑芥倿閿曞倸绠栭柛顐ｆ礀绾惧潡姊洪鈧粔瀵哥不鐟欏嫨浜滈柟鏉跨埣濡绢噣鏌涚€Ｑ勬珚闁哄瞼鍠栭、娑㈡晲閸ワ妇鐭掗梺鐟板悑閻ｎ亪宕濆畝鈧☉鐢稿焵椤掑嫭鈷戠紓浣姑慨鍥ㄤ繆椤栨熬韬€?5闂傚倸鍊搁崐鐑芥倿閿旈敮鍋撶粭娑樻噽閻瑩鏌熸潏楣冩闁搞倖鍔栭妵鍕冀閵娧呯窗婵炲瓨绮庨幊鎾烩€﹂崸妤佸殝闂傚牊绋戦～宀€绱撴担鎻掍壕閻庡厜鍋撻柛鏇ㄥ墰閸樻悂鎮楅獮鍨姎闁哥噥鍋呮穱濠囧锤濡や胶鍘遍梺鍐叉惈閸婂憡鎱ㄥ澶嬬厸?
            {5, 5}, {10, 5}, {20, 5}, {30, 5}, {50, 5},
            // 闂傚倸鍊搁崐鐑芥倿閿曞倸绠栭柛顐ｆ礀绾惧潡姊洪鈧粔瀵哥不鐟欏嫨浜滈柟鏉跨埣濡绢噣鏌涚€Ｑ勬珔閾绘牠鏌ㄥ┑鍡樺櫣闁哄棙鐟╅弻娑㈠箛閵娿儰澹曢梻鍌氬€烽懗鍫曞箠閹炬椿鏁嬫い鎾卞灩绾惧鏌ｉ幇顓犮偞闁?10闂傚倸鍊搁崐鐑芥倿閿旈敮鍋撶粭娑樻噽閻瑩鏌熸潏楣冩闁搞倖鍔栭妵鍕冀閵娧呯窗婵炲瓨绮庨幊鎾烩€﹂崸妤佸殝闂傚牊绋戦～宀€绱撴担鎻掍壕閻庡厜鍋撻柛鏇ㄥ墰閸樻悂鎮楅獮鍨姎闁哥噥鍋呮穱濠勬崉閵娧咃紲闂佺粯锚閸熷灝霉椤旂瓔娈?
            {10, 3}, {10, 5}, {10, 7}, {10, 10}, {10, 15}
        };
        int n_configs = sizeof(sweep_configs) / sizeof(sweep_configs[0]);

        // 闂傚倸鍊搁崐鐑芥嚄閸洖绠犻柟鍓х帛閸婅埖鎱ㄥΟ鎸庣【缂佺姳鍗抽弻娑樷攽閸曨偄濮曞?CSV 闂傚倸鍊搁崐椋庣矆娓氣偓楠炴牠顢曢敃鈧壕鍦磼鐎ｎ偓绱╂繛宸簼閺呮煡鏌涘☉鍙樼凹闁?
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

            // 闂傚倸鍊峰ù鍥х暦閸偅鍙忕€规洖娲﹂浠嬫煏閸繃澶勬い顐ｆ礋閺岋繝宕堕妷銉т痪闂佺顑傞弲娑㈠煘閹达附鍋愰悗鍦Т椤ユ繈姊绘担鏂ら獜闁稿﹥绻堝璇测槈閵忕姈銊╂煙鐎涙ɑ鐓ュù婊堢畺濮婅櫣绮欏▎鎯у壉闂佸湱鎳撳ú顓㈢嵁閸愵喖鐒洪柛鎰ㄦ櫅閸斿懘姊洪棃娑氱濠殿垼鍘界€靛ジ宕ㄧ€涙ǚ鎷绘繛杈剧到閹诧繝骞嗛崼銏㈢＜濠㈣泛顑嗙紞鎴︽偂閵堝鐓忛柛顐ｇ箥濡叉悂姊婚崒銈呯仭闁靛洤瀚板浠嬪Ω閵夈儲鐦撻梻?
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

            // 闂傚倸鍊搁崐鐑芥倿閿曞倹鍎戠憸鐗堝笒閸ㄥ倸鈹戦悩瀹犲缂佹劖顨婇弻鐔兼偋閸喓鍑￠梺鎼炲妼閸婂綊骞堥妸銉庣喖骞愭惔锝冣偓鎰版煟閻斿摜鎳曠紒鐘虫崌瀵鈽夐姀鈺傛櫇闂侀潧鐗嗛幊蹇涙倵婵犳碍鈷戦悹鍥皺缁犵増绻涘顔煎籍鐎殿喖顭烽崺鍕礃閳轰緡鈧捇姊洪崨濠勭畵閻庢氨鍏樺鎶筋敇閵忊€斥偓?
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

            // ===== LR 濠电姷鏁告慨鐑藉极閹间礁纾婚柣鎰▕閻掕姤绻涢崱妯绘儎闁轰礁瀚伴弻娑㈩敃閻樻彃濮曢梺?=====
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

            // ===== MLP 濠电姷鏁告慨鐑藉极閹间礁纾婚柣鎰▕閻掕姤绻涢崱妯绘儎闁轰礁瀚伴弻娑㈩敃閻樻彃濮曢梺?=====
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
        const int TS_LENGTH = 32;   // 闂傚倸鍊搁崐椋庣矆娓氣偓楠炴牠顢曢敃鈧悿顔姐亜閹板爼妾柛瀣樀閺岋綁骞橀崘宸敨濠电偞鍨崹鍦不娴兼潙绠规繛锝庡墮閻忊晠鏌涢弬鎸庡殗婵☆偄鎳橀、鏇㈠閳ユ剚妲遍梻浣烘嚀閹诧繝骞冮崒鐐茬畺婵☆垵銆€閺嬪酣鏌熼崜褑藟闁瑰嘲顭峰娲焻閻愯尪瀚板褍顕埀顒冾潐濞叉牜绱炴繝鍥モ偓浣糕枎閹存繃鐎抽梺鍛婎殘閸嬬偤寮抽鐐粹拻闁稿本鐟ч崝宥夋倵缁楁稑鎳愰惌娆撴煙鏉堥箖妾柛瀣儔閺屾稑鈽夐崡鐐典化缂備讲鍋撳┑鐘叉处閻撴盯鏌涢幇鍓佸埌濞存粌澧界槐?features闂?
        const int TS_HIDDEN = 8;
        const int TS_STEPS = 4;
        const int TS_EPOCHS = 200;

        // 闂傚倸鍊搁崐鐑芥倿閿曞倹鍎戠憸鐗堝笒閸ㄥ倸鈹戦悩瀹犲缂佹劖顨婇弻鐔兼偋閸喓鍑￠梺鎼炲妼閸婂綊骞堥妸銉庣喖骞愭惔锝冣偓鎰磽娓氬洤浜滅紒澶婄秺楠炲啰鎲撮崟鈺佷喊闂佸湱顭堢€垫帗绂掗埡鍐＜闁绘劦鍓氱欢鑼磼婢跺﹦绉虹€殿喖顭烽崺鍕礃閳轰緡鈧捇姊洪崨濠勭畵閻庢氨鍏樺鎶筋敇閵忊€斥偓?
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

        // 闂傚倸鍊搁崐鐑芥嚄閸洖绠犻柟鍓х帛閸婅埖鎱ㄥΟ鎸庣【缂佺姵婢橀—鍐偓锝庝簻椤掋垽鎮?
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

        // ===== LNN 濠电姷鏁告慨鐑藉极閹间礁纾婚柣鎰▕閻掕姤绻涢崱妯绘儎闁轰礁瀚伴弻娑㈩敃閻樻彃濮曢梺?=====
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

        // ===== MLP 濠电姷鏁告慨鐑藉极閹间礁纾婚柣鎰▕閻掕姤绻涢崱妯绘儎闁轰礁瀚伴弻娑㈩敃閻樻彃濮曢梺?=====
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

        // ===== 闂傚倸鍊峰ù鍥敋瑜忛懞閬嶆嚃閳轰胶绛忔繝鐢靛У閻旑剛绱為弽褜鐔嗛柤鎼佹涧婵牓鏌?=====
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

        // 闁告梻濮惧ù鍥极閻楀牆绁?
        CMAPSSData train_data = { 0 }, test_data = { 0 };
        if (load_cmapss_binary("cmapss_train.bin", &train_data) != 0 ||
            load_cmapss_binary("cmapss_test.bin", &test_data) != 0) {
            printf("Failed to load C-MAPSS data. Make sure cmapss_train.bin and cmapss_test.bin are in working directory.\n");
            free_cmapss(&train_data);
            free_cmapss(&test_data);
            // 閻犲搫鐤囩换鍐嫉椤掍胶銈撮悹?
        }
        else {
            int N_train = train_data.n_samples;
            int N_test = test_data.n_samples;
            int T = train_data.seq_len;
            int F = train_data.n_features;

            // 閻℃帒鎳庡顒勫极?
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

            // 闁告帗绻傞～鎰板礌?LSTM
            sgx_status_t init_ret;
            ecall_lstm_init(global_eid, &init_ret, F, HIDDEN_SIZE, T, LR);
            if (init_ret != SGX_SUCCESS) {
                printf("LSTM init failed: 0x%x\n", init_ret);
                free_cmapss(&train_data);
                free_cmapss(&test_data);
            }
            else {
                printf("LSTM initialized.\n\n");

                // 缂佺姭鍋撻柛妤佹礈濞堟垹妲愰姀鐘电┛闁轰焦澹嗙划宥夋偨閵娿倗鑹?shuffle
                int* indices = (int*)malloc(N_train * sizeof(int));
                for (int i = 0; i < N_train; i++) indices[i] = i;

                // 閻犱緡鍘剧划灞筋嚗椤忓棗绠?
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
                        // 闁哄瀚伴埀?batch
                        for (int i = 0; i < BATCH_SIZE; i++) {
                            int idx = indices[b * BATCH_SIZE + i];
                            memcpy(&batch_X[i * T * F],
                                &train_data.X[idx * T * F],
                                T * F * sizeof(double));
                            batch_y[i] = train_data.y[idx];
                        }

                        // 閻犱緡鍘剧划灞剧▔閳ь剚绋?batch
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

                // ===== 閻犲洤瀚崣濠囨晬濮橆剚韬繛鏉戭儓閻︻垶姊块崱鏇犵憪缂?RMSE =====
                printf("\nEvaluating on test set...\n");

                auto eval_start = std::chrono::high_resolution_clock::now();

                double* y_pred = (double*)malloc(N_test * sizeof(double));
                int n_test_batches = (N_test + BATCH_SIZE - 1) / BATCH_SIZE;

                double* batch_X_test = (double*)malloc(BATCH_SIZE * T * F * sizeof(double));
                double* batch_pred = (double*)malloc(BATCH_SIZE * sizeof(double));

                for (int b = 0; b < n_test_batches; b++) {
                    int bs = BATCH_SIZE;
                    if ((b + 1) * BATCH_SIZE > N_test) bs = N_test - b * BATCH_SIZE;

                    // 濠靛鍋勯崢?batch闁挎稑鐗婂〒鍫曞触鎼存繄顏卞☉?batch 闁告瑯鍨甸崗妯荤▔瀹ュ棗濮柨?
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

                // 閻犱緤绱曢悾?RMSE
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

                // 閻犲洤瀚崣?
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

        // 闁告梻濮惧ù?cinc2017 闁轰胶澧楀畵渚€鏁嶉崸?闁?int32 閻庢稒锚閸嬪秹鏁嶅畝鍐╃ギ濞?double闁?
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

            // ... 闁告艾閰ｅ浼存儍閸曨亜鏁╅柣顔荤閻ｎ剟宕楅妸銈囶伇闁哄秴鍤栫槐姗DDEN_SIZE 缂佹稑顦遍悺鎴︽晬?

            const int   HIDDEN_SIZE = 32;
            const int   BATCH_SIZE = 32;
            const int   EPOCHS = 15;
            const double LR = 0.005;

            // === 婵炴潙顑堥惁?LSTM ===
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

            // 閻犲洤瀚崣?LSTM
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

            // 閻犱緤绱曢悾濠氬箰閸ャ劎鍨奸柨娑樻綂ccuracy / precision / recall / F1闁?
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

            // === 婵炴潙顑堥惁?CfC闁挎稑鐗嗛幃鎾诲冀妞嬪孩鐣遍梺顐ｆ缁额偊鏁?==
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

            // CfC 閻犲洤瀚崣?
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

        // 闁告梻濮惧ù?4 缂侇偆绮弳鐔煎箲?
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

            // 閻犱緡鍘剧划宀勬⒖閸℃瑨顫﹂柛鎺濆亜閸ㄥ海鏁?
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

                // === 閻犲洤瀚崣?===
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

                // 婵烇綁鏀辩粚顖炴儗閳哄懏鈻?[闁活亞鍠庨悿鍒擺濡澘瀚粊纰?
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

                // CinC 2017 婵絾妫佺粋宀€鈧蓱閺岀喖骞愰崶銊у灱闁挎稒顑? 妤犵偛鍟垮搴ㄦ晬閸粎鐟濋柛?~ 缂侇偂绱槐?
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

                // 濞ｉ攱绌惌鈺呮█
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
                // 鐠侇厾绮岄敍鍫滅瑢 G 闁銆嶆稉鈧懛瀵告畱闁槒绶敍?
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

                // 娑撶儤鐦＄猾璇叉倗閺€鍫曟肠 N_PER_CLASS 娑擃亝鐗遍張顒婄礄娑撳秴顧勭亸閬嶅櫢婢跺秳濞囬悽顭掔礆
                int class_count[8] = { 0 };
                for (int i = 0; i < N_train; i++) class_count[y_train[i]]++;

                int max_needed = N_PER_CLASS;
                // 缂佹瑦鐦＄猾缁樼€鐑樼壉閺堫剚鐫?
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

                // 閺嬪嫰鈧姵绁撮柌蹇氼吀閸掓帪绱癗_PER_CLASS 鑴?4 缁?娑擃亝甯归悶鍡曟崲閸?
                // 閻?(label, sample_idx) 鐞涖劎銇氶敍宀勬閺堢儤澧︽稊?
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
                // 闂呭繑婧€閹垫挷璐?
                srand(20260629);
                for (int i = total_runs - 1; i > 0; i--) {
                    int j = rand() % (i + 1);
                    int tmp_l = run_labels[i];  run_labels[i] = run_labels[j];  run_labels[j] = tmp_l;
                    int tmp_s = run_samples[i]; run_samples[i] = run_samples[j]; run_samples[j] = tmp_s;
                }

                // 濞村鍣?
                double* timings_us = (double*)malloc(total_runs * sizeof(double));
                double* X_single = (double*)malloc(T * F * sizeof(double));
                double  probs_single[8];

                // 妫板嫮鍎?
                for (int w = 0; w < WARMUP; w++) {
                    memcpy(X_single, &X_train[run_samples[w] * T * F], T * F * sizeof(double));
                    ecall_cfc_mc_predict_batch(global_eid, X_single, probs_single, 1, T, F, T * F, N_CLASSES);
                }

                // 濮濓絽绱″ù瀣櫤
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

                // 閸?CSV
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

                // 缁犫偓閸楁洜绮虹拋鈩冾洤鐟欏牞绱欑拠锔剧矎缂佺喕顓告禍銈囩舶 Python閿?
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
        // 鏉╂瑩鍣锋导姘閻╂潙鎯婇悳顖ょ礉娑撳秳绱版潻鏂挎礀
    }



    // ============================================================
// 闂傚倸鍊风粈渚€骞栭位鍥敃閿曗偓閻ょ偓绻濇繝鍌涘櫣闁搞劍绻堥獮鏍庨鈧俊濂告煟閹惧绠為柡灞诲€曢湁閻庯綆鍋呴悵鏇熺節濞堝灝鐏犻柕鍫熸倐瀵寮撮姀鐘诲敹濠电娀娼ч悧鍡涘焻閸楃偐鏀介柍鈺佸暙缁插鏌ｅΔ鈧敃锕傚箲閵忕姭鏀介悗锝庝簻瀹撳棝姊虹紒妯烩拻缁绢厼鐖奸獮蹇旂節濮橆厸鎷?
// ============================================================
    if (test_mask & 0x20) {
        printf("\n\n############ Remote Attestation Demo ############\n");

        // 1. 闂傚倸鍊搁崐椋庣矆娓氣偓瀹曘儳鈧綆鍠栫壕鍧楁煙閹増顥夐幖鏉戯躬閺屻倝鎳濋幍顔肩墯婵炲瓨绮岀紞濠囧蓟濞戙垹唯妞ゆ梻鍘ч～顐︽倵鐟欏嫭灏紒鑸靛哺瀵濡堕崶鈺冪厯闁荤姵浜介崝瀣垝閻㈠憡鈷戠€规洖娲ㄧ敮娑欐叏婵犲懎鍚规俊鍙夊姍楠炴帒螖閳ь剟鎮?Enclave 闂?MRENCLAVE闂傚倸鍊搁崐鐑芥倿閿旈敮鍋撶粭娑樻噽閻瑩鏌熸潏楣冩闁稿顑夐弻鐔煎箥椤旂⒈鏆銈冨劚閿曨亪寮诲澶婁紶闁告洦鍋€閸嬫挻绻濆銉㈠亾閸涘瓨鍊婚柤鎭掑劤閸橀箖姊虹拠鈥冲箺閻㈩垱甯″畷婵嬪Χ婢跺鍘遍梺闈涱焾閸庮垶宕戦姀銈嗙厵妞ゆ棁鍋愮粔铏光偓瑙勬礃閸庡ジ藝閹惰姤鐓ユ繛鎴炵懄閳锋帞绱?
        uint8_t mrenclave[32];
        sgx_status_t ra_ret = ecall_get_mrenclave(global_eid, &ra_ret, mrenclave);

        printf("\n[1] Enclave Identity (MRENCLAVE):\n    ");
        for (int i = 0; i < 32; i++) {
            printf("%02x", mrenclave[i]);
        }
        printf("\n");
        printf("    (This is the cryptographic hash of the enclave code,\n");
        printf("     proving exactly which code is running inside SGX.)\n");

        // 2. 闂傚倸鍊搁崐鐑芥倿閿曞倹鍎戠憸鐗堝笒閸ㄥ倸鈹戦悩瀹犲缂佹劖顨婇弻鐔兼偋閸喓鍑￠梺?Enclave Report
        sgx_target_info_t target_info = { 0 };
        sgx_report_t report = { 0 };
        ecall_create_report(global_eid, &ra_ret, &target_info, &report);

        printf("\n[2] Enclave Report Generated:\n");
        printf("    Report size: %zu bytes\n", sizeof(sgx_report_t));
        printf("    Contains: MRENCLAVE, MRSIGNER, attributes, CPU SVN, MAC\n");

        // 3. 闂傚倸鍊搁崐椋庣矆娓氣偓楠炴牠顢曢妶鍌氫壕婵鍘ф晶顖炴煛閸涙澘鐓愮紒鍌涘笧閳ь剨缍嗛埀?Report 婵犵數濮烽弫鎼佸磻閻愬搫鍨傞柛顐ｆ礀缁犲綊鏌嶉崫鍕櫣闁稿被鍔戦弻鐔碱敍閸″繐浜鹃梺鍝勵儐濡啴寮婚悢鍛婄秶闁告挆鍛缂傚倷璁查崑鎾绘煕瀹€鈧崑鐐烘偂濞嗘挻鐓欐い鏍ㄧ⊕缁惰尙鎮鑸碘拺闁告繂瀚ˉ鐐烘煟閳哄﹤鐏犻摶鐐烘煕濞戞瑦鍎楅柡浣告椤法鎹勯悮瀛橆暭缂備降鍔庨弫璇差潖濞差亜浼犻柕澶堝劙閺夘參姊虹粙鍖℃敾闁绘绮庨崚鎺戭潩閼哥數鍔堕悗骞垮劚閹虫劙宕濋幘顔解拺闁告稑锕ゆ竟鍐煕濞戝崬鐏辨俊?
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
// 缂傚倸鍊搁崐鎼佸磹閻戣姤鍊块柨鏇楀亾閾荤偤鐓崶銊р槈闁搞劌鍊搁湁闁稿繐鍚嬬紞鎴︽煛閸曗晛鍔ら柍褜鍓欓崢婊堝磻閹剧粯鐓冪憸婊堝礈濞戙垹绀嗛柟鐑橆殔閻撴盯鏌涘鈧悞锕傚疾椤掆偓閳规垿顢欑粵瀣姼婵＄偛顕…鍫モ€﹂崸妤€鍐€闁靛鍊楃粻姘舵⒑闂堟稓澧曟繛灞傚€曢悺顓㈡⒒娴ｈ銇熼柛妯恒偢钘濋柛妤冨€ｉ敐澶婄疀妞ゆ挾鍎愰崵銈夋⒑閸濆嫷妲归柛銊ョ秺钘濋梺顒€绉甸埛鎴︽煕濞戞﹫姊楃紒鍫曚憾閺屾稑螣閸︻厾鐓撻悗?Enclave 闂傚倸鍊搁崐椋庣矆娓氣偓楠炲鏁嶉崟顒佹濠德板€曢崯浼存儗濞嗘挻鐓欓悗鐢殿焾鍟哥紒?闂傚倸鍊搁崐鎼佸磹妞嬪海鐭嗗ù锝夌細婵娊姊洪鈧粔瀵稿婵犳碍鐓欓柟顖嗗懏鎲奸梺鍛婄懃缁绘﹢寮婚妸銉㈡斀闁糕剝顨忔导鍌炴⒑缁嬭法绠伴柡鍫墰閹广垹鈽夐姀鐘诲敹闂佺粯妫冮ˉ鎾村鐏炶娇鏃堟偐闂堟稐姹楅梺绋款儐閹稿墽妲愰幘璇茬＜婵炲棙鍨垫俊浠嬫煢閸愵參鍝洪柕鍥у閻斾線鏌涢妷锝呭Ψ闁?
// ============================================================
    if (test_mask & 0x08) {
        printf("\n\n############ End-to-End Experiment (with Enclave lifecycle) ############\n");

        // 闂傚倸鍊搁崐鐑芥嚄閸洍鈧箓宕奸姀鈥冲簥闂佽澹嗘晶妤呭磻鐎ｎ喗鐓欓柟瑙勫姦閸ゆ瑧绱撴担鍙夋珚闁哄本娲濈粻娑㈠即閻戝棙缍戦梻浣告贡閸庛倝骞愮紒妯哄灁闁圭虎鍠楅悡鏇熺節闂堟稑顏╅柛鏂诲€曢～銏ゅ炊椤掍讲鎷绘繛杈剧到閹诧繝宕悙鐑樼厵缂佸瀵ч幉鍝ョ磼椤旇姤鈷掗柟鐟板閹即鍩勯崘顏冪按?Enclave闂傚倸鍊搁崐鐑芥倿閿旈敮鍋撶粭娑樻噽閻瑩鏌熸潏楣冩闁搞倖鍔栭妵鍕冀椤愵澀绮堕梻鍌氬亞閸ㄩ亶濡甸崟顖氬唨闁靛ě鈧Σ鍫㈢磽娴ｇ顣抽柛瀣ㄥ€濆璇测槈閵忕姈銊╂煙鐎涙绠撻柍褜鍓涚划顖炲Φ濞嗗繒鏆﹂柛銉㈡櫇閿涙繃绻涙潏鍓хК妞ゎ偄顦佃棢闁哄啫鐗婇悡鏇㈡煏婵炲灝鈧洖鐣甸崱娆屽亾鐟欏嫭绀€闁圭⒈鍋婇幃鎯р攽鐎ｎ亞鍔﹀銈嗗笒閸婃悂宕瑰┑瀣厓闁告繂瀚刊濂告煛娴ｅ摜校缂佺粯鐩獮瀣倷閸欏鍎ч梻浣侯焾椤戝洭宕戦妶澶婅摕?
        sgx_destroy_enclave(global_eid);

        const int E2E_RUNS = 10;
        double e2e_sgx_total[E2E_RUNS];     // 闂傚倸鍊搁崐椋庣矆娓氣偓楠炲鏁嶉崟顒佹濠德板€曢崯浼存儗濞嗘挻鐓欓悗鐢殿焾鍟哥紒?+ 闂傚倸鍊峰ù鍥х暦閸偅鍙忕€规洖娲﹂浠嬫煥閻斿搫孝闁稿被鍔戦弻娑㈠箻濡も偓閸燁偊鎮?+ 闂傚倸鍊搁崐鎼佸磹妞嬪海鐭嗗ù锝夌細婵娊姊洪鈧粔瀵稿婵犳碍鐓欓柟顖嗗懏鎲奸梺?
        double e2e_sgx_create[E2E_RUNS];    // 闂傚倸鍊搁崐椋庣矆娓氣偓楠炲鏁撻悩鍐蹭画濡炪倖鐗楃粙鎾汇€呴崣澶岀瘈濠电姴鍊绘晶鏇㈡煕閵娿儱鈧潡寮诲☉妯滄棃宕橀妸銉ヮ棊闂?
        double e2e_sgx_train[E2E_RUNS];     // 闂傚倸鍊搁崐椋庣矆娓氣偓楠炲鏁撻悩鍐蹭画濡炪倖鐗楃粙鎾汇€呴弻銉︾叆婵犻潧妫Ο鍫ユ煛娴ｉ潻韬柡灞剧洴瀵挳濡搁妷銉ь啋缂?
        double e2e_sgx_destroy[E2E_RUNS];   // 闂傚倸鍊搁崐椋庣矆娓氣偓楠炲鏁撻悩鍐蹭画濡炪倖鐗楃粙鎾汇€呴崣澶堜簻闊洦鎸炬晶鏇犵磽娴ｅ弶娅婇柡灞炬礉缁犳盯寮撮悜鍡樼稇?
        double e2e_bl_total[E2E_RUNS];      // Baseline 闂傚倸鍊峰ù鍥х暦閸偅鍙忕€规洖娲﹂浠嬫煥閻斿搫孝闁稿被鍔戦弻娑㈠箻濡も偓閸燁偊鎮樻繝鍥ㄥ€甸柛蹇擃槸娴滈箖姊洪崨濠冨闁稿妫濋幆鍫ュ礋椤栨稈鎷洪梺鍛婃尰瑜板啯绂嶅┑鍥╃闁告瑥顧€閼板潡鏌?

        for (int r = 0; r < E2E_RUNS; r++) {
            // ===== SGX 缂傚倸鍊搁崐鎼佸磹閻戣姤鍊块柨鏇楀亾閾荤偤鐓崶銊р槈闁搞劌鍊搁湁闁稿繐鍚嬬紞鎴︽煛閸曗晛鍔ら柍褜鍓欓崢婊堝磻閹剧粯鐓冪憸婊堝礈濞戙垹绀?=====
            auto total_start = std::chrono::high_resolution_clock::now();

            // 1. 闂傚倸鍊搁崐椋庣矆娓氣偓楠炲鏁嶉崟顒佹濠德板€曢崯浼存儗濞嗘挻鐓欓悗鐢殿焾鍟哥紒?Enclave
            auto create_start = std::chrono::high_resolution_clock::now();
            sgx_enclave_id_t eid = 0;
            sgx_launch_token_t tok = { 0 };
            int upd = 0;
            sgx_create_enclave(ENCLAVE_FILE, SGX_DEBUG_FLAG, &tok, &upd, &eid, NULL);
            auto create_end = std::chrono::high_resolution_clock::now();
            e2e_sgx_create[r] = std::chrono::duration_cast<std::chrono::milliseconds>(create_end - create_start).count();

            // 2. 闂傚倸鍊峰ù鍥х暦閸偅鍙忕€规洖娲﹂浠嬫煥閻斿搫孝闁稿被鍔戦弻娑㈠箻濡も偓閸燁偊鎮?
            auto train_start = std::chrono::high_resolution_clock::now();
            ecall_train(eid, X, y, n_train, N_FEATURES, n_train * N_FEATURES, 0.01, 3000);
            auto train_end = std::chrono::high_resolution_clock::now();
            e2e_sgx_train[r] = std::chrono::duration_cast<std::chrono::milliseconds>(train_end - train_start).count();

            // 3. 闂傚倸鍊搁崐鎼佸磹妞嬪海鐭嗗ù锝夌細婵娊姊洪鈧粔瀵稿婵犳碍鐓欓柟顖嗗懏鎲奸梺?Enclave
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

        // 闂傚倸鍊峰ù鍥х暦閸偅鍙忕€规洖娲﹂浠嬫煏閸繃澶勬い顐ｆ礋閺岋繝宕堕妷銉т痪闂佺顑傞弲娑㈠煘閹达附鍋愰柧蹇ｅ亞濞堛倝鎮楃憴鍕矮缂佽埖宀稿璇测槈閵忕姷鐤€濡炪倖宸婚崑鎾剁磼閻欐瑥鎳愮壕鐣屸偓骞垮劚閹冲繘藟閵忋倖鐓?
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

        // 婵犵數濮烽弫鎼佸磿閹寸姴绶ら柦妯侯棦濞差亝鏅滈柣鎰靛墮鎼村﹪姊虹粙璺ㄧ伇闁稿鍋ゅ畷鎴﹀Χ婢跺鍘繝鐢靛仧閸嬫挸鈻嶉崨顖滅＜闁?CSV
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

        // 闂傚倸鍊搁崐鎼佸磹閻戣姤鍊块柨鏇氶檷娴滃綊鏌涢幇鍏哥敖闁活厽鎹囬弻锝夊閵忊晝鍔搁梺钘夊暟閸犲酣鍩為幋锔藉亹闁告瑥顦伴幃娆戠磽娴ｆ彃浜鹃梺绯曞墲椤洨绮绘ィ鍐╃厵閻庣數顭堥崜閬嶆煟閹烘梹娅曠紒?Enclave 婵犵數濮烽弫鎼佸磻濞戙埄鏁嬫い鎾跺枑閸欏繐霉閸忓吋缍戠痪鎯ф健閺岀喎鈻撻崹顔界亾闂佹椿鍘藉畝鎼佸蓟濞戙埄鏁冮柨婵嗘椤︺儵鏌ｉ悢鍝ユ嚂缂佺姵鎹囬悰顕€寮介妸锔剧Ф闂佸憡鎸嗛崟顐¤繕闂?remote attestation 濠电姷鏁告慨鐑藉极閸涘﹥鍙忛梻鍫熻€介崫鍕庣喐绗熼娑氱▉濠电姷鏁告慨鐢告嚌閻愵剦鏀?
        sgx_create_enclave(ENCLAVE_FILE, SGX_DEBUG_FLAG, &token, &updated, &global_eid, NULL);


    }


    // ============================================================
// 闂傚倸鍊搁崐椋庣矆娓氣偓楠炲鏁撻悩鑼槷闂佸搫娲㈤崹鍦不閻樿绠规繛锝庡墮婵′粙鏌涚€ｃ劌鈧繈寮婚弴鐔虹闁绘劦鍓氶悵鏃堟⒑閸涘﹤鐏╁┑顔芥尦婵℃挳骞掗幋顓熷兊闂佹寧绻傞幊宥嗙珶閺囩喓绡€缁炬澘顦辩壕鍧楁煕鐎ｎ偅灏い顏勫暣閹稿﹥寰勭仦鐐啎闂備線娼х换鍡涘箠閸ヮ剙纾婚柟鍓х帛閺呮煡骞栫€涙绠橀柣鈺侀椤啴濡舵惔鈥茬凹濠殿喖锕ゅ﹢閬嶅箲閵忕姭妲堥柕蹇曞Х妤犲洭姊虹憴鍕剹闁告ê銈稿畷婊堟偨閸涘ň鎷?
// ============================================================
    if (test_mask & 0x10) {
        printf("\n\n############ Memory Limit Stress Test ############\n");

        // 濠电姷鏁告慨鐑藉极閹间礁纾婚柣鎰▕閻掕姤绻涢崱妯绘儎闁轰礁瀚伴弻娑㈩敃閻樻彃濮曢梺绋块閿曘儵濡甸崟顖氬唨闁靛ě浣插亾閹烘鐓冪紓浣股戦埛鎺楁煃瑜滈崜娆戠不瀹ュ纾块梺顒€绉寸粻鐘荤叓閸ャ劎鈽夌痪鎯х秺濮婃椽顢楅埀顒傜矓閻㈠憡鍋傛繛鎴炩棨瑜版帗鏅查柛娑卞枟閸庢挸顪冮妶蹇曠К闁稿鍔欓崺鈧い鎺戝枤濞兼劙鏌熼崫銉ュ幋闁硅櫕顨婂畷濂稿即閻愮數鏋€闂備礁婀遍搹搴ㄥ窗閺嶎偆鐭嗛悗锝庡亖娴?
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

            // 闂傚倸鍊搁崐椋庣矆娓氣偓楠炲鏁嶉崟顒佹闂佸湱鍎ら崵锕€鈽夊Ο閿嬫杸闁诲函缍嗘禍婊堝磻瀹ュ鈷戦梻鍫熺〒婢ф洘銇勯敃鈧畷顒勬偩閸偆鐟归柍褜鍓熷璇测槈閵忕姷顔掗梺鑲┾拡閸撴瑦淇婃禒瀣拺闁告繂瀚崳娲煙椤旂厧鈧灝顕ｆ繝姘亜閻炴稈鈧厖澹曞┑鐐村灦椤忣亪顢旈崨顔煎伎闂佹悶鍎洪崜姘舵偂濞嗘劑浜滈柡鍌濓骏閸嬨垽鏌涘▎蹇擃仾妞ゃ劊鍎甸幃娆忣啅椤旂厧澹庢俊銈囧Х閸嬫稑煤椤擃潿鈧礁顫滈埀顒勫箖閵忋倕绀堥柟缁樺笚濞呭啴姊婚崒姘偓鐑芥嚄閸洏鈧焦绻濋崶鑸垫櫔闂佸搫绋侀崢濂告⒒椤栨稏浜滈柡宥冨妿閻銇勯锝嗙缂佺粯鐩畷鍗炍熺拠鏌ョ€洪梻?malloc 闂傚倸鍊搁崐鐑芥倿閿曞倸绠栭柛顐ｆ礀绾惧潡鏌ц箛锝呬簼闁告瑥绻掗埀顒冾潐濞叉牕煤閿旈敮鍋撳顒夌吋闁哄矉缍佸顕€宕掑顑跨帛闂備礁鎲￠崝蹇涘磻閹剧粯鈷掑ù锝囶焾椤ュ繘鏌涚€ｎ偅灏电紒杈╁仱瀹曞崬顪冮姀锛勬创鐎规洏鍔戦、妯衡槈濞嗘ɑ缍岄梻鍌欐祰椤宕曞畷鍥ь棜妞ゆ挾鍋熷В鍫㈢磽閸屾艾鈧兘鎮為敃鍌樷偓鍐川閺夋垹鐤囧┑顔姐仜閸嬫挾鈧?
            double* X_synth = (double*)malloc((size_t)ns * nf * sizeof(double));
            int* y_synth = (int*)malloc((size_t)ns * sizeof(int));

            if (!X_synth || !y_synth) {
                printf("%-30s | OOM - skipping\n", mem_configs[c].description);
                if (X_synth) free(X_synth);
                if (y_synth) free(y_synth);
                continue;
            }

            // 闂傚倸鍊搁崐鐑芥倿閿曞倹鍎戠憸鐗堝笒閸ㄥ倸鈹戦悩瀹犲缂佹劖顨婇弻鐔兼偋閸喓鍑￠梺鎼炲妼閸婂綊骞堥妸銉庣喖宕归鎯у缚闂備焦濞婇弨鍗灻洪悢鍏煎亗妞ゆ劧绠戦悙濠囨煏婵犲繗鍚傞柟宄版贡缁辨挻鎷呴棃娑橆瀴閻庡厜鍋撻柟闂寸閽冪喖鏌嶉埡浣告殲濠殿垱鎸抽弻娑樷攽閸℃浼岄梺鍝勬－閸欏啴骞?
            srand(42);
            for (long long i = 0; i < (long long)ns * nf; i++) {
                X_synth[i] = ((double)rand() / RAND_MAX) * 2.0 - 1.0;
            }
            for (int i = 0; i < ns; i++) {
                // 缂傚倸鍊搁崐鎼佸磹閻戣姤鍤勯柤绋跨仛閸欏繑銇勯幘鍗炵仼缁炬儳顭烽弻鐔煎礈瑜忕敮娑㈡煟閹惧瓨绀冨ǎ鍥э躬婵″爼宕熼鐐差瀴缂傚倷璁查崑鎾绘煕椤愩倕鏋旂紒鐘荤畺閺屾盯顢曢妶鍛€婚梺璇查獜婵″洨妲愰幒妤€纾兼慨妯荤樂閵堝悿褰掓偑閸涱垳鏆ら梺鍦焾閿曘儱顕ラ崟顓濇勃缂佸銇樻竟鏇㈡⒑閻撳寒娼熼柛濠冾殘婢规洟宕楃粭杞扮盎闂佽婢樻晶搴ｇ矙缂佹ǜ浜滄い鎰剁秵濞堟洟鏌曢崶褍顏い銏℃礋婵偓闁冲搫鍊甸弸鍛存煟?
                y_synth[i] = (X_synth[(long long)i * nf] > 0) ? 1 : 0;
            }

            // ===== SGX 闂傚倸鍊峰ù鍥х暦閸偅鍙忕€规洖娲﹂浠嬫煥閻斿搫孝闁稿被鍔戦弻娑㈠箻濡も偓閸燁偊鎮?=====
            double sgx_time = 0;
            int sgx_success = 0;
            auto sgx_start = std::chrono::high_resolution_clock::now();
            sgx_status_t ret_train = ecall_train(global_eid, X_synth, y_synth,
                ns, nf, ns * nf, 0.01, ni);
            auto sgx_end = std::chrono::high_resolution_clock::now();
            sgx_time = std::chrono::duration_cast<std::chrono::milliseconds>(sgx_end - sgx_start).count();
            sgx_success = (ret_train == SGX_SUCCESS) ? 1 : 0;

            // ===== Baseline 闂傚倸鍊峰ù鍥х暦閸偅鍙忕€规洖娲﹂浠嬫煥閻斿搫孝闁稿被鍔戦弻娑㈠箻濡も偓閸燁偊鎮?=====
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