"""
modules/secure_app_modules/risk_calculator.py
SECURITY TOOL: OWASP Risk Rating Calculator
  Scores threat agent, vulnerability, technical impact, and business impact
  factors to produce a standardised risk rating for pentest findings.
"""
from flask import Blueprint, request, render_template

risk_calculator_bp = Blueprint('risk_calculator', __name__)


def _rate(v):
    if v < 3: return 'LOW'
    if v < 6: return 'MEDIUM'
    if v < 9: return 'HIGH'
    return 'CRITICAL'


@risk_calculator_bp.route('/risk-calculator', methods=['GET', 'POST'])
def risk_calculator():
    result = None
    if request.method == 'POST':
        try:
            get = lambda k: int(request.form.get(k, 0))
            # Likelihood factors
            likelihood = (get('skill') + get('motive') + get('opportunity') + get('size') +
                          get('discovery') + get('exploit') + get('awareness') + get('detection')) / 8
            # Impact factors
            tech_impact = (get('conf_loss') + get('integ_loss') + get('avail_loss') + get('account')) / 4
            biz_impact  = (get('financial') + get('reputation') + get('non_comply') + get('privacy')) / 4
            overall     = (likelihood + tech_impact) / 2

            result = {
                'likelihood':        round(likelihood, 2),
                'likelihood_rating': _rate(likelihood),
                'tech_impact':       round(tech_impact, 2),
                'tech_rating':       _rate(tech_impact),
                'biz_impact':        round(biz_impact, 2),
                'biz_rating':        _rate(biz_impact),
                'overall':           round(overall, 2),
                'overall_rating':    _rate(overall),
            }
        except (ValueError, TypeError):
            result = {'error': 'Please fill in all fields with valid values'}
    return render_template('secure/risk_calculator.html', result=result)
