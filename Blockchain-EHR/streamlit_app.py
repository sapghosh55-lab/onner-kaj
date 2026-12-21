import streamlit as st
from modules import database as db

st.set_page_config(
    page_title="Secure EHR",
    page_icon="🏥",
    layout="wide"
)

db.init_db()

st.title("🏥 Blockchain-Based Secure EHR")
st.subheader("Electronic Health Records Management System")

st.markdown("---")

if "user" not in st.session_state:
    st.session_state.user = None

if st.session_state.user is None:

    login, register = st.tabs(["Login", "Patient Registration"])

    with login:
        st.subheader("Login to your account")

        username = st.text_input("Username")
        password = st.text_input("Password", type="password")

        if st.button("Login"):
            user = db.authenticate(username, password)

            if user:
                st.session_state.user = user
                st.rerun()
            else:
                st.error("Invalid username or password")

    with register:
        st.subheader("Create Patient Account")

        name = st.text_input("Full Name")
        new_username = st.text_input("Choose Username")
        new_password = st.text_input(
            "Choose Password", type="password"
        )

        if st.button("Register"):
            if name.strip() and new_username.strip() and len(new_password) >= 8:
                success, result = db.register_patient(
                    name, new_username, new_password
                )

                if success:
                    st.success(f"Account created! Patient ID: {result}")
                else:
                    st.error(result)
            else:
                st.warning("Enter all details and use at least 8 characters.")

    st.info("Demo Doctor: doctor / doctor123")
    st.info("Demo Auditor: auditor / auditor123")
    st.info("Demo Admin: admin / admin123")

else:

    user = st.session_state.user

    st.sidebar.title("Secure EHR")
    st.sidebar.write("Welcome,", user["full_name"])
    st.sidebar.write("Role:", user["role"])

    if st.sidebar.button("Logout"):
        st.session_state.user = None
        st.rerun()

    st.success(f"Logged in as {user['full_name']}")

    if user["role"] == "patient":
        st.header("👤 Patient Dashboard")
        st.write("Manage your medical records.")
        st.write("Upload records and manage doctor permissions.")

    elif user["role"] == "doctor":
        st.header("🩺 Doctor Dashboard")
        st.write("Request access to patient medical records.")

    elif user["role"] == "auditor":
        st.header("📋 Auditor Dashboard")
        st.write("Monitor system activity and audit records.")

    elif user["role"] == "admin":
        st.header("🛡️ Administrator Dashboard")
        st.write("Monitor the EHR system.")

    else:
        st.error("Unknown role")