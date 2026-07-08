#!/usr/bin/env python3
"""
PDF Report Generator for Secure Browser Auditor
"""

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib.colors import HexColor, white, black
from reportlab.lib.enums import TA_CENTER
from datetime import datetime


class PDFReportGenerator:
    def __init__(self, results):
        self.results = results
        self.styles = getSampleStyleSheet()
        
        self.styles.add(ParagraphStyle(
            name='CustomTitle',
            fontSize=32,
            textColor=HexColor('#00d4ff'),
            spaceAfter=20,
            alignment=TA_CENTER,
            fontName='Helvetica-Bold'
        ))
        
        self.styles.add(ParagraphStyle(
            name='SectionHeader',
            fontSize=20,
            textColor=HexColor('#00d4ff'),
            spaceAfter=10,
            spaceBefore=15,
            fontName='Helvetica-Bold'
        ))
    
    def generate(self, filepath):
        doc = SimpleDocTemplate(
            filepath,
            pagesize=A4,
            rightMargin=50,
            leftMargin=50,
            topMargin=50,
            bottomMargin=50
        )
        
        story = []
        r = self.results
        
        # Title
        story.append(Paragraph("SECURE BROWSER AUDITOR", self.styles['CustomTitle']))
        story.append(Paragraph("Professional Security Assessment Report", self.styles['Title']))
        story.append(Spacer(1, 20))
        
        # Meta info
        meta_data = [
            ['Report Generated:', datetime.now().strftime('%Y-%m-%d %H:%M:%S')],
            ['Target URL:', r.get('url', 'Unknown')],
            ['Domain:', r.get('domain', 'Unknown')],
        ]
        
        meta_table = Table(meta_data, colWidths=[2*inch, 4*inch])
        meta_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), HexColor('#16213e')),
            ('TEXTCOLOR', (0, 0), (0, -1), white),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, HexColor('#1a1a2e')),
            ('BACKGROUND', (1, 0), (1, -1), HexColor('#1a1a2e')),
            ('TEXTCOLOR', (1, 0), (1, -1), white),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('LEFTPADDING', (0, 0), (-1, -1), 10),
            ('TOPPADDING', (0, 0), (-1, -1), 8),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
        ]))
        story.append(meta_table)
        story.append(Spacer(1, 30))
        
        # Executive Summary
        story.append(Paragraph("EXECUTIVE SUMMARY", self.styles['SectionHeader']))
        
        score = r.get('score', {})
        score_val = score.get('score', 0)
        grade = score.get('grade', 'F')
        risk = score.get('risk', 'UNKNOWN')
        
        score_color = '#2ecc71' if score_val >= 80 else '#f39c12' if score_val >= 60 else '#e74c3c'
        
        score_data = [
            ['Security Score', f'{score_val}/100'],
            ['Grade', grade],
            ['Risk Level', risk],
        ]
        
        score_table = Table(score_data, colWidths=[2.5*inch, 2.5*inch])
        score_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), HexColor('#16213e')),
            ('TEXTCOLOR', (0, 0), (0, -1), white),
            ('TEXTCOLOR', (1, 0), (1, 0), HexColor(score_color)),
            ('TEXTCOLOR', (1, 1), (1, 1), HexColor(score_color)),
            ('TEXTCOLOR', (1, 2), (1, 2), HexColor(score_color)),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTNAME', (1, 0), (1, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 14),
            ('GRID', (0, 0), (-1, -1), 2, HexColor('#00d4ff')),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('TOPPADDING', (0, 0), (-1, -1), 15),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 15),
        ]))
        story.append(score_table)
        story.append(Spacer(1, 20))
        
        if risk == 'LOW':
            verdict = "TARGET IS RELATIVELY SECURE."
        elif risk == 'MEDIUM':
            verdict = "TARGET HAS MODERATE SECURITY ISSUES."
        elif risk == 'HIGH':
            verdict = "TARGET HAS HIGH SECURITY RISKS."
        else:
            verdict = "TARGET IS CRITICALLY VULNERABLE!"
        
        story.append(Paragraph(f"<b>Verdict:</b> {verdict}", self.styles['Normal']))
        story.append(PageBreak())
        
        # URL Analysis
        story.append(Paragraph("URL ANALYSIS", self.styles['SectionHeader']))
        
        url_items = r.get('url_analysis', [])
        if url_items:
            url_data = [['Check', 'Status', 'Details']]
            for item in url_items:
                color = '#2ecc71' if item['color'] == 'green' else '#f39c12' if item['color'] == 'orange' else '#e74c3c'
                url_data.append([
                    item['check'],
                    f'<font color="{color}"><b>{item["status"]}</b></font>',
                    item['detail']
                ])
            
            url_table = Table(url_data, colWidths=[1.5*inch, 1.2*inch, 3.3*inch])
            url_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), HexColor('#00d4ff')),
                ('TEXTCOLOR', (0, 0), (-1, 0), black),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 11),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 10),
                ('BACKGROUND', (0, 1), (-1, -1), HexColor('#1a1a2e')),
                ('TEXTCOLOR', (0, 1), (-1, -1), white),
                ('GRID', (0, 0), (-1, -1), 1, HexColor('#16213e')),
                ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                ('LEFTPADDING', (0, 0), (-1, -1), 8),
                ('TOPPADDING', (0, 0), (-1, -1), 8),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ]))
            story.append(url_table)
        
        story.append(PageBreak())
        
        # Security Headers
        story.append(Paragraph("SECURITY HEADERS ANALYSIS", self.styles['SectionHeader']))
        
        hr = r.get('header_results', {})
        story.append(Paragraph(f"<b>Score:</b> {hr.get('score', 0)}/{hr.get('max', 80)}", self.styles['Normal']))
        story.append(Spacer(1, 10))
        
        for finding in hr.get('findings', []):
            if finding['status'] == 'MISSING':
                story.append(Paragraph(
                    f'<font color="#e74c3c"><b>MISSING: {finding["name"]}</b></font>',
                    self.styles['Normal']
                ))
                story.append(Paragraph(f'<b>Severity:</b> {finding["severity"]}', self.styles['Normal']))
                story.append(Paragraph(f'<b>Impact:</b> {finding["impact"]}', self.styles['Normal']))
                story.append(Paragraph(f'<b>OWASP:</b> {finding["owasp"]}', self.styles['Normal']))
                story.append(Paragraph(f'<b>MITRE:</b> {finding["mitre"]}', self.styles['Normal']))
                story.append(Spacer(1, 10))
            else:
                story.append(Paragraph(
                    f'<font color="#2ecc71"><b>PASS: {finding["name"]}</b></font>',
                    self.styles['Normal']
                ))
                story.append(Spacer(1, 5))
        
        story.append(PageBreak())
        
        # SSL/TLS
        story.append(Paragraph("SSL/TLS CERTIFICATE", self.styles['SectionHeader']))
        
        ssl = r.get('ssl', {})
        if ssl.get('valid'):
            ssl_data = [
                ['Property', 'Value'],
                ['Subject', ssl.get('subject', 'Unknown')],
                ['Issuer', ssl.get('issuer', 'Unknown')],
                ['Version', ssl.get('version', 'Unknown')],
                ['Days Until Expiry', str(ssl.get('days_until_expiry', 0))],
            ]
            
            ssl_table = Table(ssl_data, colWidths=[2*inch, 4*inch])
            ssl_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), HexColor('#00d4ff')),
                ('TEXTCOLOR', (0, 0), (-1, 0), black),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                ('BACKGROUND', (0, 1), (-1, -1), HexColor('#1a1a2e')),
                ('TEXTCOLOR', (0, 1), (-1, -1), white),
                ('GRID', (0, 0), (-1, -1), 1, HexColor('#16213e')),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                ('LEFTPADDING', (0, 0), (-1, -1), 10),
                ('TOPPADDING', (0, 0), (-1, -1), 8),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ]))
            story.append(ssl_table)
        else:
            story.append(Paragraph(f'<font color="#e74c3c"><b>SSL Error:</b> {ssl.get("error", "Unknown")}</font>', self.styles['Normal']))
        
        story.append(PageBreak())
        
        # Port Scan
        story.append(Paragraph("PORT SCAN RESULTS", self.styles['SectionHeader']))
        
        ports = r.get('ports', [])
        if ports:
            port_data = [['Port', 'Service', 'Risk', 'Recommendation']]
            for p in ports:
                color = '#e74c3c' if p['risk'] == 'CRITICAL' else '#f39c12' if p['risk'] == 'HIGH' else '#2ecc71'
                port_data.append([
                    str(p['port']),
                    p['service'],
                    f'<font color="{color}"><b>{p["risk"]}</b></font>',
                    p['recommendation']
                ])
            
            port_table = Table(port_data, colWidths=[0.8*inch, 1.2*inch, 1*inch, 3*inch])
            port_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), HexColor('#00d4ff')),
                ('TEXTCOLOR', (0, 0), (-1, 0), black),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('BACKGROUND', (0, 1), (-1, -1), HexColor('#1a1a2e')),
                ('TEXTCOLOR', (0, 1), (-1, -1), white),
                ('GRID', (0, 0), (-1, -1), 1, HexColor('#16213e')),
                ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                ('LEFTPADDING', (0, 0), (-1, -1), 8),
                ('TOPPADDING', (0, 0), (-1, -1), 8),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ]))
            story.append(port_table)
        else:
            story.append(Paragraph("No open ports found.", self.styles['Normal']))
        
        story.append(PageBreak())
        
        # Recommendations
        story.append(Paragraph("SECURITY RECOMMENDATIONS", self.styles['SectionHeader']))
        
        recommendations = []
        
        for item in r.get('url_analysis', []):
            if item['status'] in ['SUSPICIOUS', 'UNSAFE']:
                recommendations.append(f"URL Issue: {item['detail']}")
        
        for f in hr.get('findings', []):
            if f['status'] == 'MISSING':
                recommendations.append(f"Add {f['name']}: {f['recommendation']}")
        
        if r.get('cookies', {}).get('status') == 'WEAK':
            recommendations.append("Secure all cookies with Secure, HttpOnly, and SameSite flags")
        
        if not ssl.get('valid'):
            recommendations.append("Install valid SSL certificate from trusted CA")
        
        for p in ports:
            if p['risk'] in ['CRITICAL', 'HIGH']:
                recommendations.append(f"Port {p['port']}: {p['recommendation']}")
        
        if recommendations:
            for i, rec in enumerate(recommendations, 1):
                story.append(Paragraph(f"{i}. {rec}", self.styles['Normal']))
                story.append(Spacer(1, 5))
        else:
            story.append(Paragraph("No critical recommendations.", self.styles['Normal']))
        
        doc.build(story)
        return True
