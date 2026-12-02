"""Streamlit interface for analyzing new emails, SMS messages, and URLs."""
import subprocess

from cloud_setup import prepare_cloud

import os
from pathlib import Path

import streamlit as st

from phishing_pipeline import analyze_and_render
from phishing_text import extract, extract_sms, extract_url


def pick_mode(channel, text, sender="", subject=""):
    """Auto mode: use B only when the extractor finds signals; otherwise use A.

    The study found that an empty signals block ("No suspicious signals found")
    reduced detection, so Auto leaves the block out when it would be empty.
    This runs the local extractor only; it does not call the model.
    """
    if channel == "email":
        signals = extract(sender, subject, text)
    elif channel == "sms":
        signals = extract_sms(text)
    else:
        signals = extract_url(text)
    return "A" if "No suspicious signals found" in signals else "B"

# Configure the browser tab and page layout.
st.set_page_config(
    page_title="Phishing Analysis",
    page_icon="🔎",
    layout="centered",
)

# Prepare hosting dependencies before accepting analysis requests.
try:
    with st.spinner("Preparing diagram tools. The first startup may take a few minutes..."):
        prepare_cloud()
except (OSError, RuntimeError, subprocess.TimeoutExpired):
    st.error(
        "Diagram tools could not be prepared. "
        "Please check the deployment logs."
    )
    st.stop()

st.title("Phishing Analysis")
st.write(
    "Analyze an email, SMS message, or URL and view "
    "the model's prediction and explanation."
)

st.caption(
    "Inputs are sent to Groq for analysis. "
    "Inputs and results are saved in local project logs."
)


# Preserve the latest result when Streamlit reruns the page.
# This prevents interface updates from triggering another model request.
if "analysis_result" not in st.session_state:
    st.session_state.analysis_result = None

if "analyzed_input" not in st.session_state:
    st.session_state.analyzed_input = None


# Choose the input channel.
input_type = st.selectbox(
    "Input Type",
    ["Email", "SMS", "URL"],
)
channel = input_type.lower()


# A sends the input without extracted indicators in the prompt.
# B includes the input and the indicators extracted by the text module.
# C is a separate study group that reuses prompt A for selected URLs.
# It is therefore not a third mode for analyzing arbitrary new inputs.
# Auto (the default) chooses A or B for each input with pick_mode().
AUTO = "Auto (experimental)"

mode_choice = st.selectbox(
    "Analysis Mode",
    [AUTO, "A", "B"],
    help=(
        "Auto: uses B when indicators are found, otherwise A. "
        "A: Analyze the input without extracted indicators. "
        "B: Analyze the input with extracted indicators."
    ),
)

if mode_choice == AUTO:
    st.caption("Auto: B is used when indicators are found, otherwise A.")
elif mode_choice == "A":
    st.caption("Mode A: Input without extracted indicators.")
else:
    st.caption("Mode B: Input with extracted indicators.")


# Sender and subject are relevant only to email inputs.
sender = ""
subject = ""

if channel == "email":
    sender = st.text_input(
        "Sender",
        placeholder="Name <sender@example.org>",
    )
    subject = st.text_input("Subject")


# URLs use a single-line field.
# Email and SMS inputs use a text area that accepts multiple paragraphs.
if channel == "url":
    st.info(
        "Analysis is based on the URL text only. "
        "The destination page is not inspected."
    )
    text = st.text_input(
        "URL",
        placeholder="https://example.org",
    )
else:
    text = st.text_area(
        "Email Body" if channel == "email" else "SMS Message",
        height=200,
        placeholder="Paste the message here...",
    )


# Include the selected mode when identifying the current input.
# A result from mode A must not be shown as a result from mode B.
current_input = (channel, sender, subject, text, mode_choice)


# Send a request only after the user clicks Analyze.
if st.button("Analyze", type="primary"):
    # Clear the previous result before validating a new request.
    st.session_state.analysis_result = None
    st.session_state.analyzed_input = None

    if not text.strip():
        st.warning("Please enter a message or URL.")

    elif not os.getenv("GROQ_API_KEY"):
        st.error(
            "GROQ_API_KEY was not found. "
            "Set the environment variable and restart the app."
        )

    else:
        try:
            # Resolve Auto to A or B before calling the model.
            if mode_choice == AUTO:
                condition = pick_mode(channel, text, sender, subject)
            else:
                condition = mode_choice

            with st.spinner("Analyzing input and preparing the result..."):
                # Use the selected mode and the existing integrated pipeline.
                # The pipeline skips diagrams for benign predictions.
                # Attack diagrams can receive up to three repair requests.
                result = analyze_and_render(
                    channel=channel,
                    text=text,
                    condition=condition,
                    sender=sender,
                    subject=subject,
                    max_repairs=3,
                )

            # Store both the result and the input that produced it.
            st.session_state.analysis_result = result
            st.session_state.analyzed_input = current_input
            st.session_state.used_mode = condition

        except (ValueError, OSError):
            # Avoid exposing raw exceptions or sensitive details in the UI.
            st.error(
                "The analysis could not be completed. "
                "Check your connection and local project setup."
            )


# Read the stored result without making another model request.
result = st.session_state.analysis_result

if result is not None:
    # Hide results that belong to a different input or analysis mode.
    if st.session_state.analyzed_input != current_input:
        st.info(
            "The input or analysis mode has changed. "
            "Click Analyze to get a new result."
        )

    else:
        st.divider()
        used_mode = st.session_state.get("used_mode", "?")
        if mode_choice == AUTO:
            st.caption(f"Input Type: {input_type} | Analysis Mode: {used_mode} (chosen by Auto)")
        else:
            st.caption(f"Input Type: {input_type} | Analysis Mode: {used_mode}")

        analysis = result["text_result"]

        # A failed text analysis must not be displayed as benign.
        if not analysis["success"]:
            st.error(
                "Text analysis failed. No prediction is available. "
                "Details were saved in the local log."
            )

        else:
            st.subheader("Model Prediction")

            if analysis["verdict"] == "attack":
                st.error("Potential Attack")
            else:
                st.success("Benign")

            st.caption(
                "This is a model prediction, not a guarantee "
                "that the input is safe or malicious."
            )

            # Keep the explanation visible even when diagram rendering fails.
            st.subheader("Explanation")

            # Display the explanation as text, not executable HTML or Markdown.
            st.text(analysis["explanation"])

            if result["diagram_status"] == "skipped_benign":
                st.info(
                    "No diagram is generated for a benign prediction."
                )

            else:
                st.subheader("Diagram")
                drawing = result.get("diagram_result") or {}

                # A fallback image is a notice, not a successful detailed diagram.
                if not drawing.get("success"):
                    st.warning(
                        drawing.get("notice")
                        or (
                            "The detailed diagram could not be rendered. "
                            "Please read the text explanation."
                        )
                    )

                # The pipeline provides either the detailed image or fallback.
                image_path = drawing.get("display_image_path")

                if image_path and Path(image_path).is_file():
                    st.image(image_path)

                elif drawing.get("success"):
                    st.warning(
                        "The diagram image could not be found."
                    )

        st.caption("The result was saved in the local project logs.")