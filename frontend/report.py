from fpdf import FPDF
import datetime


def generate_pdf(result, malware_prob, reasons):
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    # Title
    pdf.set_font("Arial", "B", 16)
    pdf.cell(0, 10, "MsDroid - Android Malware Analysis Report", ln=True, align="C")

    pdf.ln(5)
    pdf.set_font("Arial", "", 11)
    pdf.cell(0, 8, f"Generated on: {datetime.datetime.now()}", ln=True)

    pdf.ln(10)

    # Result box
    pdf.set_font("Arial", "B", 12)
    pdf.cell(0, 8, f"Final Classification: {result}", ln=True)

    pdf.set_font("Arial", "", 11)
    pdf.cell(0, 8, f"Malware Probability (GNN): {malware_prob:.2f}", ln=True)

    pdf.ln(8)

    # Explanation
    if result == "MALWARE" and reasons:
        pdf.set_font("Arial", "B", 12)
        pdf.cell(0, 8, "Explanation:", ln=True)

        pdf.set_font("Arial", "", 11)
        for r in reasons:
            # avoid unicode dash issues
            r = r.encode("latin-1", "ignore").decode("latin-1")
            pdf.multi_cell(0, 8, f"- {r}")

    else:
        pdf.set_font("Arial", "", 11)
        pdf.multi_cell(
            0, 8,
            "No malicious behaviour detected. "
            "Application behaviour is consistent with benign apps."
        )

    pdf.ln(8)

    # Tips
    pdf.set_font("Arial", "B", 12)
    pdf.cell(0, 8, "Malware Prevention Tips:", ln=True)

    pdf.set_font("Arial", "", 11)
    tips = [
        "Install apps only from trusted sources",
        "Avoid apps requesting unnecessary permissions",
        "Keep Android OS updated",
        "Review app permissions regularly"
    ]

    for t in tips:
        pdf.multi_cell(0, 8, f"- {t}")

    file_name = "msdroid_analysis_report.pdf"
    pdf.output(file_name)

    return file_name
