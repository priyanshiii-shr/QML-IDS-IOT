import streamlit as st
import pandas as pd
import joblib

st.set_page_config(
    page_title="Quantum IDS",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Quantum Machine Learning Intrusion Detection System")

st.write("Upload NSL-KDD (.txt) or CSV (.csv) file.")

uploaded_file = st.file_uploader(
    "Upload Dataset",
    type=["txt", "csv"]
)

if uploaded_file is not None:

    try:

        columns = [
            "duration","protocol_type","service","flag","src_bytes","dst_bytes",
            "land","wrong_fragment","urgent","hot","num_failed_logins",
            "logged_in","num_compromised","root_shell","su_attempted",
            "num_root","num_file_creations","num_shells",
            "num_access_files","num_outbound_cmds","is_host_login",
            "is_guest_login","count","srv_count","serror_rate",
            "srv_serror_rate","rerror_rate","srv_rerror_rate",
            "same_srv_rate","diff_srv_rate","srv_diff_host_rate",
            "dst_host_count","dst_host_srv_count",
            "dst_host_same_srv_rate","dst_host_diff_srv_rate",
            "dst_host_same_src_port_rate",
            "dst_host_srv_diff_host_rate",
            "dst_host_serror_rate",
            "dst_host_srv_serror_rate",
            "dst_host_rerror_rate",
            "dst_host_srv_rerror_rate",
            "label",
            "difficulty"
        ]

        if uploaded_file.name.endswith(".txt"):
            df = pd.read_csv(
                uploaded_file,
                header=None,
                names=columns
            )
        else:
            df = pd.read_csv(uploaded_file)

        st.success("✅ File Uploaded Successfully")

        st.subheader("Dataset Preview")
        st.dataframe(df.head())

        st.write("Rows:", len(df))
        st.write("Columns:", len(df.columns))

        if st.button("🔍 Predict"):

            model = joblib.load("results/models/random_forest.joblib")

            feature_names = joblib.load(
                "results/models/feature_names.joblib"
            )

            scaler = joblib.load(
                "results/models/scaler.joblib"
            )

            X = df.copy()

            if "label" in X.columns:
                X = X.drop(columns=["label"])

            if "difficulty" in X.columns:
                X = X.drop(columns=["difficulty"])

            X = pd.get_dummies(X)

            X = X.reindex(columns=feature_names, fill_value=0)

            X = scaler.transform(X)

            predictions = model.predict(X)

            df["Prediction"] = predictions

            normal = (predictions == 0).sum()
            attack = (predictions == 1).sum()

            st.success("Prediction Completed ✅")

            c1, c2 = st.columns(2)

            c1.metric("Normal", normal)
            c2.metric("Attack", attack)

            st.subheader("Prediction Result")

            st.dataframe(df.head())

            csv = df.to_csv(index=False).encode("utf-8")

            st.download_button(
                "📥 Download Prediction CSV",
                csv,
                "prediction.csv",
                "text/csv"
            )

    except Exception as e:
        st.error(str(e))