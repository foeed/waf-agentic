import json
import matplotlib.pyplot as plt
import seaborn as sns
import numpy as np

# Load metrics from the JSON file
with open("/home/foeed/nextgen-waf/waf-decision-tree/models/metrics-latest.json", "r") as f:
    metrics = json.load(f)

# Extract data
dataset_path = metrics["dataset"]
samples = metrics["samples"]
accuracy = metrics["accuracy"]
confusion_matrix = np.array(metrics["confusion"])
labels = metrics["labels"]

# Plot the confusion matrix
def plot_confusion_matrix(confusion_matrix, labels):
    plt.figure(figsize=(8, 6))
    sns.heatmap(confusion_matrix, annot=True, fmt="d", cmap="Blues", xticklabels=labels, yticklabels=labels)
    plt.title("Confusion Matrix")
    plt.xlabel("Predicted Labels")
    plt.ylabel("True Labels")
    plt.tight_layout()
    plt.savefig("confusion_matrix.png")
    plt.show()

# Plot accuracy as a bar chart
def plot_accuracy(accuracy, samples):
    plt.figure(figsize=(6, 4))
    plt.bar(["Accuracy"], [accuracy], color="green")
    plt.ylim(0, 1.1)
    plt.title("Model Accuracy")
    plt.text(0, accuracy + 0.02, f"{accuracy*100:.2f}%", ha="center", fontsize=12)
    plt.ylabel("Accuracy")
    plt.tight_layout()
    plt.savefig("accuracy.png")
    plt.show()

# Generate the plots
print(f"Dataset: {dataset_path}")
print(f"Total Samples: {samples}")
print(f"Accuracy: {accuracy * 100:.2f}%")

plot_confusion_matrix(confusion_matrix, labels)
plot_accuracy(accuracy, samples)