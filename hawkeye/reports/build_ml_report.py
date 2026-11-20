from pathlib import Path
import json
import hashlib
import sys
import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from data.loader import load_unsw_nb15

OUT = ROOT / 'reports'
FIG = OUT / 'ml_figures'
FIG.mkdir(parents=True, exist_ok=True)
B = json.loads((ROOT / 'models/benchmark_summary.json').read_text())
M = B['benchmarks']
sample = load_unsw_nb15(str(ROOT / 'data/UNSW_NB15_testing-set.csv'), 6000)
plt.rcParams.update({'font.family': 'DejaVu Sans', 'font.size': 10, 'axes.spines.top': False, 'axes.spines.right': False})

def save(name):
    plt.tight_layout()
    plt.savefig(FIG / name, dpi=190, bbox_inches='tight', facecolor='white')
    plt.close()

names = ['Isolation\nForest', 'Random\nForest', 'XGBoost', 'Logistic\nRegression', 'MLP']
fig, ax = plt.subplots(figsize=(9, 3.6))
x = np.arange(5)
for i, (key, label, color) in enumerate([('accuracy','Accuracy','#163d63'),('recall','Recall','#138b8b'),('f1_score','F1','#d6a03a')]):
    ax.bar(x+(i-1)*.24, [v[key] for v in M.values()], .24, label=label, color=color)
ax.set_xticks(x, names); ax.set_ylim(0,1.12); ax.set_ylabel('Score'); ax.legend(ncol=3, loc='upper left'); ax.grid(axis='y', alpha=.15)
save('binary_comparison.png')

fig, axes = plt.subplots(1, 2, figsize=(9,3.4))
for ax, key in zip(axes, ['random_forest','xgboost']):
    a=np.array(M[key]['confusion_matrix']); ax.imshow(a,cmap='Blues')
    for (i,j), v in np.ndenumerate(a): ax.text(j,i,str(v),ha='center',va='center',color='white' if v>a.max()/2 else '#163d63',fontsize=15)
    ax.set_xticks([0,1],['Normal','Attack']); ax.set_yticks([0,1],['Normal','Attack']); ax.set_xlabel('Predicted'); ax.set_ylabel('Actual'); ax.set_title(M[key]['model_name'])
save('confusion_matrices.png')

fig, ax=plt.subplots(figsize=(9,3.5))
for key,v in M.items(): ax.plot(v['roc_curve']['fpr'],v['roc_curve']['tpr'],label=f"{v['model_name']} (AUC {v['roc_auc']:.4f})")
ax.plot([0,1],[0,1],'--',color='gray'); ax.set_xlabel('False positive rate'); ax.set_ylabel('True positive rate'); ax.legend(fontsize=8); ax.grid(alpha=.15)
save('roc.png')

fig,ax=plt.subplots(figsize=(9,3.5))
features=M['random_forest']['top_features'][::-1]
ax.barh([v[0] for v in features],[v[1] for v in features],color='#138b8b'); ax.set_xlabel('Random Forest impurity-based importance')
save('importance.png')

doc=Document()
sec=doc.sections[0]
sec.page_height=Inches(11.69); sec.page_width=Inches(8.27)
sec.top_margin=Inches(.7); sec.bottom_margin=Inches(.65); sec.left_margin=sec.right_margin=Inches(.8)
normal=doc.styles['Normal']; normal.font.name='Calibri'; normal.font.size=Pt(11)
normal.paragraph_format.space_after=Pt(7); normal.paragraph_format.line_spacing=1.12
for name,size in [('Title',27),('Heading 1',19),('Heading 2',13)]:
    doc.styles[name].font.name='Calibri'; doc.styles[name].font.size=Pt(size); doc.styles[name].font.color.rgb=RGBColor.from_string('163D63')
header=sec.header.paragraphs[0]; header.text='HAWKEYE-AI  |  MACHINE LEARNING PROJECT REPORT'; header.style='Caption'
footer=sec.footer.paragraphs[0]; footer.alignment=2
footer.add_run('MCA • Semester 3   |   ')
field=OxmlElement('w:fldSimple'); field.set(qn('w:instr'),'PAGE'); footer._p.append(field)

def p(text): return doc.add_paragraph(text)
def h(text): doc.add_heading(text,2)
def page(title): doc.add_page_break(); doc.add_heading(title,1)
def table(headers, rows, size=9):
    t=doc.add_table(rows=1, cols=len(headers)); t.style='Light Shading Accent 1'
    for c,v in zip(t.rows[0].cells,headers): c.text=str(v)
    for row in rows:
        for c,v in zip(t.add_row().cells,row): c.text=str(v)
    for row in t.rows:
        pr=row._tr.get_or_add_trPr(); pr.append(OxmlElement('w:cantSplit'))
        for c in row.cells:
            for para in c.paragraphs:
                para.paragraph_format.space_after=Pt(4)
                for run in para.runs: run.font.size=Pt(size)
    return t
def figure(name,caption): doc.add_picture(str(FIG/name),width=Inches(6.5)); doc.add_paragraph(caption,'Caption')

p("SVKM’s NMIMS\nMukesh Patel School of Technology Management & Engineering").alignment=1
doc.add_paragraph('\nA MINI PROJECT REPORT ON','Subtitle').alignment=1
doc.add_paragraph('HawkEye-AI','Title').alignment=1
doc.add_paragraph('Machine Learning for Network Intrusion Detection,\nAttack Classification and Explainable Analysis','Subtitle').alignment=1
p('\nSubmitted for the course\nMACHINE LEARNING').alignment=1
table(['Academic Details',''],[['Programme','Master of Computer Applications (MCA)'],['Semester','3'],['Group Number','9'],['Academic Year','2026–2027'],['Faculty / Guide','Dr. Pravin Shrinath'] ],11)
p('\nSubmitted by').alignment=1
table(['Student Name','Roll Number'],[['Chhag Achal','A012'],['Harsh Makwana','A018']],11)
p('\nAn experimental study using UNSW-NB15 network flow data.').alignment=1

page('1. Abstract and Report Overview')
p('HawkEye-AI is a machine learning prototype for identifying suspicious network flows and classifying attack families. This report focuses on the learning pipeline: dataset preparation, numerical feature selection, supervised and unsupervised modelling, comparative evaluation, dimensionality reduction and interpretable analysis. The application dashboard provides a practical interface for reviewing results; cloud operations serve as the application context.')
p('The saved experiment contains 6,000 sampled records, 39 numerical features and a 1,500-record holdout. It compares Isolation Forest, Random Forest, XGBoost, Logistic Regression and a Multi-Layer Perceptron (MLP). XGBoost records 95.13% binary accuracy and 0.9648 F1, while Random Forest records 95.00% accuracy and 0.9896 ROC-AUC. A separate ten-class Random Forest achieves 76.47% accuracy and 0.4735 macro-F1, exposing substantial difficulty with rare attack classes. Isolation Forest achieves only 13.03% attack recall in this configuration.')
p('The findings support supervised tree ensembles for this sampled benchmark, but do not establish performance on unseen production networks or novel attack families. The report documents the internal holdout design, class imbalance, preprocessing inconsistencies in interactive inference, and the limits of heuristic feature explanations. All reported benchmark values come from the project’s saved experiment; this report does not present them as a newly executed training run.')
p('Keywords: intrusion detection, supervised learning, anomaly detection, ensemble learning, UNSW-NB15, PCA, explainability.')
h('Report contents')
table(['Section','Focus'],[['2','Introduction, problem statement and objectives'],['3','Background and tools'],['4','Dataset and exploratory analysis'],['5','Preprocessing and experimental methodology'],['6','Algorithms and configurations'],['7','System architecture and implementation'],['8','Binary classification results'],['9','Error analysis and ROC curves'],['10','Multiclass attack classification'],['11','Feature interpretation and PCA'],['12','Limitations and future work'],['13','Contributions and conclusion'],['14','References and reproducibility appendix']])

page('2. Introduction, Problem and Objectives')
h('2.1 Introduction')
p('Network flow records describe communication through measurements such as duration, bytes, packet counts, timing and connection statistics. Learning from these features provides a useful setting for studying classification and anomaly detection. HawkEye-AI applies several learning methods to the same numerical representation, allowing their assumptions and error patterns to be compared.')
p('Binary classification predicts whether a flow belongs to normal traffic or an attack. Multiclass classification predicts its attack family, including a Normal class. Anomaly detection instead identifies unusual observations without using attack labels during fitting. An unusual flow is not automatically malicious, and an attack need not be rare in a benchmark dataset.')
h('2.2 Problem statement')
p('Given a labelled collection of network flows, construct a reproducible experimental pipeline that separates model inputs from target labels, trains comparable algorithms, and measures both detection quality and error costs. The central question is whether supervised models distinguish attacks more effectively than a fixed-contamination outlier detector on the available sampled data, and how well those features distinguish individual attack families.')
h('2.3 Objectives')
for text in ['Prepare a consistent numerical representation of UNSW-NB15 traffic and inspect the class distribution.', 'Compare five binary models using a common stratified holdout and accuracy, precision, recall, F1 and ROC-AUC.', 'Train a multiclass classifier and report per-class support and macro-F1 alongside overall accuracy.', 'Investigate feature importance and a two-dimensional PCA projection without treating either as causal evidence.', 'Persist models and evaluation summaries, and connect them to an interactive ML workbench.', 'Identify implementation limitations and define improvements that can be evaluated in later experiments.']:
    doc.add_paragraph(text,'List Bullet')
h('2.4 Scope')
p('The report analyses the existing local code and stored experiment. It does not claim a production deployment, measured analyst productivity gains, successful zero-day detection, or a comparison against published methods under their official protocols. Cloud telemetry, risk scoring and incident response modules are supporting application components rather than the core ML evaluation.')

page('3. Background and Tools')
h('3.1 Learning approaches')
p('Isolation Forest repeatedly partitions observations using random feature splits. Points isolated through shorter paths receive stronger outlier scores. Its contamination setting controls the fitted decision threshold; it is not an estimate of attack probability [2]. In HawkEye-AI, the unsupervised model is fitted on a mixed training partition without consulting its labels.')
p('Random Forest aggregates decision trees to learn nonlinear feature interactions and reduce the instability of individual trees [3]. XGBoost uses gradient-boosted trees, combining successive learners within a boosting framework [4]. The implementation compares both approaches with a linear Logistic Regression baseline and a feedforward MLP.')
p('These methods answer different questions. Supervised models exploit known attack labels, whereas Isolation Forest tests a rarity assumption. Their comparison is useful for this dataset but should not be read as a general ranking of supervised learning against anomaly detection.')
h('3.2 Implementation tools')
table(['Tool / resource','Role in this project'],[['Python','Training entry point, data processing and reportable experiment logic'],['pandas / NumPy','Tabular loading, feature matrices and numerical calculations'],['scikit-learn','Isolation Forest, Random Forest, Logistic Regression, MLP, scaling, PCA and metrics'],['XGBoost','Optional boosted-tree binary classifier; present in the saved benchmark'],['joblib / JSON','Model persistence and portable experiment summaries'],['Streamlit','ML workbench and SOC dashboard'],['UNSW-NB15','Labelled network intrusion benchmark [1]'],['pytest','Existing automated checks for ML and application modules'] ],10)
h('3.3 ML concepts demonstrated')
p('The project demonstrates supervised and unsupervised learning, train/test separation, numerical preprocessing, ensemble methods, regularized linear classification, neural networks, multiclass evaluation, dimensionality reduction and model interpretation. It also illustrates why imbalanced datasets require more than accuracy and why inference must reproduce the training transformation exactly.')
h('3.4 Supporting AI functionality')
p('The application includes an optional language-model explanation layer. This layer generates descriptive text from alert context; it is not one of the five trained classifiers and is not responsible for the reported benchmark predictions. Its output must be distinguished from model-specific feature attribution and from verified causal explanations.')

page('4. Dataset and Exploratory Analysis')
p('UNSW-NB15 includes normal activity and nine attack categories generated in a cyber-range environment [1]. HawkEye loads the local CSV, renames flow measurements, preserves binary labels, and derives normalized attack-family labels. The local file is named UNSW_NB15_testing-set.csv, but contains 175,341 rows. UNSW documents 175,341 rows for its training partition and 82,332 for its testing partition [1]. The filename therefore cannot establish official partition provenance.')
h('4.1 Reconstructed sample distribution')
p('Applying the current loader with sample_size=6000 reconstructs the following distribution. Sampling is proportional by class with rounding and a minimum per-class allocation, followed by a seeded shuffle. The resulting sample contains 1,916 normal flows and 4,084 attack flows. No missing cells were observed in this loaded sample.')
table(['Class','Sample records','Share'],[[k.capitalize(),v,f'{v/60:.2f}%'] for k,v in sample.label.value_counts().items()])
h('4.2 Features and targets')
p('The saved experiment uses 39 numerical features. These cover duration and byte volumes; source and destination packet counts; rates and loads; TTL values; packet loss and timing; TCP window and handshake measurements; and connection-count statistics. Target labels, record identifiers, synthetic timestamps and synthetic IP addresses are excluded from the canonical feature list.')
p('The binary target uses 0 for normal and 1 for attack. The multiclass target uses ten categories: Analysis, Backdoor, DoS, Exploits, Fuzzers, Generic, Normal, Reconnaissance, Shellcode and Worms. Protocol and service text fields are retained for application context but are not encoded as categorical inputs in this experiment.')
h('4.3 Class imbalance')
p('Normal and Generic dominate the sample, while Worms has only four records. This imbalance makes per-class evaluation essential. A model that performs well on frequent classes can still fail completely on rare attacks. The binary holdout contains 479 normal records and 1,021 attacks, so a classifier that always predicts attack would achieve 68.07% accuracy.')

page('5. Preprocessing and Experimental Methodology')
h('5.1 Data preparation')
p('data/loader.py maps dur to duration, sbytes to bytes_sent and dbytes to bytes_recv. It preserves the original numeric target as binary_label when an attack category is available, then normalizes category names. Missing numerical values are filled with zero when the feature matrix is constructed. This simple strategy is reproducible but does not distinguish a true zero from an unavailable measurement.')
h('5.2 Holdout design')
p('train_benchmark_arena uses train_test_split with test_size=0.25, random_state=42 and binary-label stratification. For 6,000 observations, 4,500 are available for training and 1,500 for evaluation. All five binary models share the same split. The multiclass classifier creates its own split stratified by attack family, so its test rows need not be identical to the binary test rows.')
p('The local CSV is sampled and then split internally. This is an internal holdout experiment, not a verified evaluation on the official untouched UNSW-NB15 test partition. No cross-validation, repeated-seed uncertainty estimate or independent external dataset evaluation is stored in the benchmark summary.')
h('5.3 Scaling and model inputs')
p('The benchmark fits Isolation Forest, Random Forest and XGBoost on unscaled numerical inputs. Logistic Regression and MLP receive StandardScaler transformations fitted only on the training partition; the same scaler transforms the holdout. PCA separately standardizes its visualization sample. Although an MLPreprocessor with RobustScaler is fitted before the benchmark split, its transformed matrix is not used by the benchmark estimators.')
p('That preprocessor also stores feature means and standard deviations from the whole sample for interactive explanations. These baselines include holdout observations and are not benign-only statistics. Future experiments should fit every learned preprocessing and explanation baseline on training data alone.')
h('5.4 Evaluation metrics')
table(['Metric','Definition / purpose'],[['Accuracy','(TP + TN) / N; total fraction classified correctly'],['Precision','TP / (TP + FP); fraction of predicted attacks that are attacks'],['Recall','TP / (TP + FN); fraction of attacks detected'],['F1','2 × precision × recall / (precision + recall)'],['Specificity','TN / (TN + FP); fraction of normal flows retained'],['ROC-AUC','Ranking quality across decision thresholds'],['Macro-F1','Unweighted average of per-class F1 values'],['Weighted-F1','Per-class F1 weighted by class support']])
p('Attack is the positive class. Confusion matrices use actual classes as rows and predicted classes as columns. Reported times are saved measurements from one run and are not controlled hardware benchmarks.')

page('6. Algorithms and Configurations')
table(['Model','Configuration in current training code','Input'],[['Isolation Forest','100 trees; contamination=0.15; seed=42','Raw'],['Random Forest (binary)','60 trees; max_depth=12; class_weight=balanced; seed=42','Raw'],['XGBoost','60 trees; max_depth=6; learning_rate=0.1; eval_metric=logloss; seed=42','Raw'],['Logistic Regression','C=1.0; max_iter=300; seed=42','Standardized'],['MLP','Hidden layers (64, 32); max_iter=150; early_stopping=True; seed=42','Standardized'],['Random Forest (multiclass)','75 trees; max_depth=14; class_weight=balanced; seed=42','Raw'] ],10)
h('6.1 Isolation Forest')
p('The implementation converts predict() = −1 to an attack prediction and negates decision_function() for anomaly ranking. It min–max normalizes the held-out scores for ROC calculation. This monotonic rescaling does not calibrate a probability. With 15% contamination, the model seeks a relatively small outlier population even though attacks form approximately 68% of this sample; malicious traffic can consequently be common rather than statistically isolated.')
h('6.2 Supervised ensembles')
p('The binary Random Forest uses balanced class weights and limited tree depth. XGBoost uses a fixed number of boosting rounds and a learning rate of 0.1. These settings are code defaults rather than the outcome of a documented hyperparameter search. Their saved accuracy difference is small, so a single holdout does not establish statistically significant superiority.')
h('6.3 Linear and neural baselines')
p('Logistic Regression provides a relatively simple decision boundary after standardization. The MLP introduces nonlinear hidden layers and early stopping. Scaling is important because these methods depend on feature magnitudes during optimization. The configured maximum iteration counts are limits, not statements that every model ran for that many iterations.')
h('6.4 Multiclass learning')
p('Attack-family labels are encoded into integer indices, and a separate Random Forest learns the ten-class task. Balanced class weights compensate partly for unequal representation, but cannot replace sufficient minority-class observations. The multiclass label encoder is saved alongside the model so predicted indices can be translated consistently.')

page('7. System Architecture and Implementation')
h('7.1 Training and evaluation workflow')
table(['Stage','Processing','Output'],[['1. Load','Read local CSV; normalize columns and labels','Sampled DataFrame'],['2. Select','Choose canonical numerical fields; fill missing values','39-feature matrix and targets'],['3. Split','Seeded stratified 75:25 holdout','Training and evaluation partitions'],['4. Transform','Fit StandardScaler on training data for LR / MLP','Model-specific input matrices'],['5. Learn','Fit five binary models and a separate multiclass RF','Trained estimators'],['6. Evaluate','Compute predictions, confusion matrices and metrics','Benchmark dictionaries'],['7. Explore','Compute PCA and feature importance summaries','Visualization and interpretation data'],['8. Persist','Save joblib artifacts and JSON summary','Reusable local experiment artifacts']])
h('7.2 Source modules')
table(['File','ML responsibility'],[['data/loader.py','Dataset loading, column normalization and sampling'],['pipeline/detect.py','Canonical feature selection and operational anomaly detector'],['pipeline/ml_engine.py','Training, evaluation, PCA, heuristic explanations and persistence'],['train_ml.py','Command-line training and benchmark reporting'],['dashboard/ml_workbench.py','Interactive model comparison and flow simulation'],['models/benchmark_summary.json','Saved metrics used for this report'],['tests/test_ml_engine.py','Existing ML unit checks']])
h('7.3 Training versus operational detection')
p('The research benchmark fits models on a training partition and evaluates a held-out partition. The operational detect_anomalies function instead fits Isolation Forest on the current batch and flags observations in that same batch. Operational alert counts therefore should not be presented as held-out classification performance.')
h('7.4 Persistence and interactive inference')
p('The repository contains saved binary models, a multiclass model and encoder, a preprocessor and a separate scaler. The interactive predict_flow_sample path currently applies the robust preprocessor to estimators fitted on raw inputs. This training/inference mismatch means the simulator’s predictions cannot be assumed to reproduce the benchmark. The report records this limitation without changing project code or model files.')

page('8. Binary Classification Results')
p('Source: models/benchmark_summary.json, saved timestamp 28 October 2026, 15:11:51 UTC. These are existing saved results, not measurements from a new training run. Every binary confusion matrix totals 1,500 holdout observations.')
table(['Model','Accuracy','Precision','Recall','F1','ROC-AUC'],[[v['model_name'],f"{v['accuracy']:.2%}",f"{v['precision']:.2%}",f"{v['recall']:.2%}",f"{v['f1_score']:.4f}",f"{v['roc_auc']:.4f}"] for v in M.values()])
figure('binary_comparison.png','Figure 8.1. Binary performance plotted directly from the stored benchmark summary.')
h('8.1 Interpretation')
p('XGBoost has the highest recorded accuracy (95.13%) and F1 (0.9648). Random Forest is close in accuracy (95.00%) and has the highest ROC-AUC (0.9896). XGBoost correctly classifies 1,427 of 1,500 records, compared with 1,425 for Random Forest: a difference of only two records.')
p('MLP has the highest attack recall (98.33%), missing 17 attacks, but produces 91 false positives. Logistic Regression misses 21 attacks and produces 96 false positives. These results illustrate the operational trade-off between detecting attacks and avoiding unnecessary alerts.')
p('Isolation Forest records 33.73% accuracy and 0.2111 F1, below the always-attack accuracy baseline of 68.07%. This configuration is unsuitable as the sole detector for this labelled sample. Its ROC-AUC of 0.3420 further indicates that the stored anomaly ranking aligns poorly with the attack target.')

page('9. Error Analysis and Ranking Performance')
figure('confusion_matrices.png','Figure 9.1. Random Forest and XGBoost holdout confusion matrices.')
p('Random Forest produces 43 false positives and 32 false negatives. XGBoost reduces missed attacks to 22 while increasing false positives to 51. Random Forest has 91.02% specificity versus 89.35% for XGBoost. Model selection therefore depends on the relative cost of missed attacks and additional investigations.')
figure('roc.png','Figure 9.2. ROC curves reconstructed from stored, subsampled curve points; AUC labels use the stored full-score calculation.')
p('ROC-AUC describes ranking across thresholds rather than performance at one chosen threshold. The stored curves contain at most 30 sampled points, so integrating the plotted lines need not reproduce the saved AUC exactly. Threshold tuning should use a validation partition rather than repeated optimization on this holdout.')

page('10. Multiclass Attack Classification')
p('The ten-class Random Forest records 76.47% accuracy, 0.4735 macro-F1 and 0.7779 weighted-F1. The large gap between macro and weighted F1 indicates that performance is concentrated in more frequent classes. The model correctly classifies 1,147 of 1,500 held-out observations.')
table(['Class','Precision','Recall','F1','Support'],[[r['class'],f"{r['precision']:.3f}",f"{r['recall']:.3f}",f"{r['f1_score']:.3f}",r['support']] for r in B['multiclass_benchmark']['per_class_metrics']],10)
h('10.1 Stronger categories')
p('Generic achieves 0.982 F1, while Normal achieves 0.905. These categories account for 821 of the 1,500 multiclass test records. Fuzzers and Reconnaissance show moderate F1 scores of 0.696 and 0.694. The results suggest useful discrimination for some families, but not uniform reliability across the taxonomy.')
h('10.2 Rare and overlapping categories')
p('Backdoor and Worms both have zero recall in the saved result. Worms has only one test observation, making its score highly unstable; Backdoor has 15. Analysis has 0.158 F1 and Shellcode has 0.308. These weaknesses would be obscured by reporting overall accuracy alone.')
p('The confusion matrix shows 62 Exploits observations predicted as DoS and 41 DoS observations predicted as Exploits. It also shows 63 Normal observations predicted as Fuzzers. Such errors indicate overlap in the available representation, although the matrix alone does not establish the underlying cause.')
h('10.3 Evaluation implications')
p('Binary attack detection is easier than reliably naming every attack family in this experiment. A user-facing system should retain uncertainty and avoid treating a predicted taxonomy label as confirmed incident evidence. Future experiments should increase minority-class coverage and compare class-specific precision–recall behavior under a consistent validation protocol.')

page('11. Feature Interpretation and PCA')
figure('importance.png','Figure 11.1. Ten highest stored Random Forest feature importances.')
p('Source TTL (sttl, 0.1647) and connection-state/TTL count (ct_state_ttl, 0.1158) have the largest stored Random Forest importance values. Load, rate, timing and packet-size features also contribute. These are impurity-based global importances, not probabilities or causal effect sizes; correlated features can share or distort importance.')
h('11.1 Local explanation heuristic')
p('explain_instance_prediction ranks features using contribution_j = |(x_j − mean_j) / std_j| × importance_j. It highlights unusual feature values weighted by global Random Forest importance. The baseline is computed from the full mixed sample, not only benign observations. The method is a heuristic ranking, not SHAP, LIME, a decomposition of predicted probability or proof of why a particular attack occurred.')
h('11.2 Principal Component Analysis')
p('compute_pca_projection standardizes a visualization sample of at most 1,500 rows and computes two principal components. The saved explained-variance ratios are 26.39% for PC1 and 10.66% for PC2, totaling 37.05%. Thus 62.95% of variance lies outside the plotted plane. Visual overlap or separation in two dimensions cannot establish classifier performance.')
p('PCA is an exploratory visualization branch in this implementation; its components are not the input features for the five benchmark models. The saved summary contains variance ratios but no point coordinates, so this report does not fabricate a scatterplot from unavailable saved coordinates.')

page('12. Limitations and Future Work')
table(['Observed limitation','Proposed improvement'],[['Unverified official partition identity; internal split of one local CSV','Verify dataset origin and hashes; preserve the official training/testing separation.'],['Single holdout and fixed model settings','Tune on training-only folds and report repeated-seed or confidence-interval estimates.'],['Rare categories have very low support','Acquire more representative minority data; compare training-only resampling and cost-sensitive learning.'],['15% contamination on an attack-majority sample','Evaluate benign-only novelty training and tune thresholds on separate validation data.'],['Interactive inference uses a transformation different from tree-model training','Package each estimator with its exact preprocessing and verify batch/single-row parity.'],['Explanation baselines use the full mixed sample','Fit training-only baselines; compare heuristic rankings with faithful attribution methods.'],['Missing values replaced by zero; categorical fields omitted','Evaluate imputation indicators and categorical encoding within training pipelines.'],['No external network evaluation or drift study','Test across networks and time windows, and monitor feature and error-rate drift.'] ],10)
h('12.1 Reproducibility limitations')
p('The stored summary includes a timestamp, sample size, feature names and metrics, but not a source-data hash, complete environment lockfile, saved row identifiers or the training machine specification. Current code defaults explain the intended setup, but are not proof of every setting used to create the saved artifact. Reported timings should therefore be treated as descriptive only.')
h('12.2 Boundaries of the evidence')
p('No held-out attack-family experiment is recorded, so zero-day detection is not established. No controlled analyst study measures triage-time improvement. No experiment demonstrates reliable transfer from this network dataset to live cloud telemetry. Cloud metadata and response features provide a demonstration context but cannot substitute for ML validation.')
h('12.3 Recommended next experiment')
p('First align preprocessing between training and inference. Then verify dataset partitions, fit transformations only on training folds, and use a validation set for model and threshold selection. Finally evaluate once on the untouched test set, reporting class support, confusion matrices, macro-F1, precision–recall metrics and uncertainty. Preserve the dataset hash, split indices, library versions and model configuration with that run.')

page('13. Contributions and Conclusion')
h('13.1 Individual contributions')
p('The responsibilities below are adapted from the supplied project report. They preserve its attribution and do not assign unverified authorship of newer ML extensions.')
table(['Student','Roll','Contribution relevant to the ML report'],[['Chhag Achal','A012','Original report credits the Isolation Forest engine and UNSW-NB15 evaluation, AI explanation integration, risk scoring, integration testing and academic documentation.'],['Harsh Makwana','A018','Original report credits data ingestion and normalization, synthetic telemetry generation, dashboard access controls, unit validation and performance benchmarking; these support the ML data and application workflow.']],10)
p('The original contribution statement does not separately identify authorship of XGBoost, Logistic Regression, MLP, multiclass classification or PCA. Individual attribution for these extensions should be confirmed by the team before submission.')
h('13.2 Conclusion')
p('HawkEye-AI provides a practical study of network intrusion detection through multiple machine learning approaches. The recorded experiment shows strong binary performance from supervised models on an internally sampled holdout: XGBoost achieves 95.13% accuracy and Random Forest achieves 95.00%. Their error patterns differ, with XGBoost missing fewer attacks and Random Forest producing fewer false alarms.')
p('The experiment also exposes the limits of headline accuracy. Isolation Forest performs poorly under the current contamination assumption and attack-heavy distribution. Multiclass Random Forest reaches 76.47% accuracy but only 0.4735 macro-F1, with no correct Backdoor or Worms detections in the holdout. These findings demonstrate why class-level metrics and explicit baseline comparisons are necessary.')
p('Feature importance and PCA help inspect the representation, while the explanation heuristic can surface unusual measurements for analyst review. Neither constitutes causal proof. The next step is a stricter reproducibility and validation workflow, including verified dataset partitions and consistent training/inference preprocessing. The project therefore serves as an educational ML prototype with measurable strengths and clearly documented limitations.')

page('14. References and Reproducibility Appendix')
h('14.1 References')
refs=[
'[1] UNSW Canberra, “The UNSW-NB15 Dataset.” Dataset description and original-paper references. https://research.unsw.edu.au/projects/unsw-nb15-dataset (accessed 31 October 2026).',
'[2] scikit-learn, “Novelty and Outlier Detection,” Isolation Forest section. https://scikit-learn.org/stable/modules/outlier_detection.html (accessed 31 October 2026).',
'[3] scikit-learn, “Ensembles: Gradient boosting, random forests, bagging, voting, stacking.” https://scikit-learn.org/stable/modules/ensemble.html (accessed 31 October 2026).',
'[4] XGBoost contributors, “XGBoost Documentation.” https://xgboost.readthedocs.io/en/stable/ (accessed 31 October 2026).',
'[5] HawkEye-AI project source: data/loader.py, pipeline/detect.py, pipeline/ml_engine.py, train_ml.py and dashboard/ml_workbench.py. Local implementation inspected for this report.',
'[6] HawkEye-AI, models/benchmark_summary.json. Stored experiment timestamp: 2026-10-28T15:11:51Z. Primary source for all reported model metrics.',
'[7] HawkEye_CC_Project Report.docx. Supplied source report; used for project identity, academic details and original contribution attribution.'
]
for r in refs: p(r)
h('14.2 Reproduction commands')
p('From the HawkEye project root, the following command recreates the intended sample size and split in a separate output directory. It is provided for reproducibility and was not executed as part of this document conversion.')
p('python train_ml.py --data-path data/UNSW_NB15_testing-set.csv --sample-size 6000 --test-split 0.25 --output-dir reports/reproduced_models')
p('Existing ML checks can be run with: python -m pytest tests/test_ml_engine.py -q. Passing unit tests would validate covered software behavior, not establish generalization or eliminate the preprocessing limitations described in this report.')
h('14.3 Report provenance')
p('Prepared from the supplied Word report, current local source code, the existing benchmark summary and a reconstruction of the 6,000-row sample distribution. Charts were generated from stored results. No original source code, training dataset or saved model was modified during conversion.')
p('Benchmark summary SHA-256: '+hashlib.sha256((ROOT/'models/benchmark_summary.json').read_bytes()).hexdigest())

doc.core_properties.title='HawkEye-AI: Machine Learning for Network Intrusion Detection'
doc.core_properties.subject='Machine Learning Project Report'
doc.core_properties.author='Chhag Achal (A012); Harsh Makwana (A018)'
target=OUT/'HawkEye_ML_Project_Report.docx'
doc.save(target)
print(target)
print(f'Paragraphs: {len(doc.paragraphs)}; tables: {len(doc.tables)}; figures: {len(doc.inline_shapes)}')
