"""Connect single-sample text analysis to rendering. No work runs on import.

python phishing_pipeline.py --test
python phishing_pipeline.py --channel sms --condition B
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4
from unittest.mock import patch

from phishing_text import analyze_artifact
from phishing_diagrams import generate_diagram

LIVE_LOG_DIR = Path(__file__).resolve().parent / 'outputs' / 'live_logs'


def analyze_and_render(channel, text, condition='B', sender='', subject='', max_repairs=3):
    """Keep text and drawing outcomes separate; preserve original model output."""
    if type(max_repairs) is not int or not 0 <= max_repairs <= 3:
        raise ValueError('max_repairs must be an integer from 0 to 3.')
    run_id = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ') + '_' + uuid4().hex[:8]
    # Fail before a paid request if the result directory cannot be created.
    LIVE_LOG_DIR.mkdir(parents=True, exist_ok=True)
    result = {
        'run_id': run_id,
        'saved_at_utc': None,
        'text_result': analyze_artifact(channel, text, condition, sender, subject),
        'diagram_result': None,
        'diagram_status': 'not_attempted',
        'max_repairs': max_repairs,
    }
    analysis = result['text_result']
    if not analysis['success']:
        result['diagram_status'] = 'text_analysis_failed'
    elif analysis['verdict'] == 'benign':
        # Preserve any returned Mermaid in text_result, but do not render it.
        result['diagram_status'] = 'skipped_benign'
    else:
        drawing = generate_diagram(analysis['diagram'], 'live_' + run_id, max_repairs=max_repairs)
        result['diagram_result'] = drawing
        result['diagram_status'] = ('rendered' if drawing['success'] else
                                    'fallback' if drawing['fallback_used'] else 'failed')
    # Live inputs are separate from study logs and the original CSV.
    path = LIVE_LOG_DIR / (run_id + '.json')
    result['log_path'] = str(path)
    result['saved_at_utc'] = datetime.now(timezone.utc).isoformat()
    with path.open('x', encoding='utf-8') as file:
        json.dump(result, file, ensure_ascii=False, indent=2)
    return result


def test_pipeline():
    """Test routing with simulated replies and temporary files, without network."""
    from tempfile import TemporaryDirectory
    with TemporaryDirectory() as folder, patch.dict(analyze_and_render.__globals__, LIVE_LOG_DIR=Path(folder)):
        for verdict, valid, status in [('benign', True, 'skipped_benign'),
                                       ('attack', True, 'rendered'),
                                       (None, False, 'text_analysis_failed')]:
            reply = {'success': valid, 'verdict': verdict, 'explanation': 'Test explanation',
                     'diagram': 'flowchart TD\nA-->B', 'error': None if valid else 'API error'}
            with patch(__name__ + '.analyze_artifact', return_value=reply), patch(
                __name__ + '.generate_diagram', return_value={'success': True, 'fallback_used': False}
            ) as render:
                result = analyze_and_render('sms', 'Synthetic test')
                assert result['diagram_status'] == status
                assert render.call_count == int(valid and verdict == 'attack')
                assert Path(result['log_path']).is_file()
        with patch(__name__ + '.analyze_artifact', return_value={
            'success': True, 'verdict': 'attack', 'explanation': 'Keep this text', 'diagram': 'bad'
        }), patch(__name__ + '.generate_diagram', return_value={'success': False, 'fallback_used': True}):
            result = analyze_and_render('sms', 'Synthetic test')
            assert result['diagram_status'] == 'fallback'
            assert result['text_result']['explanation'] == 'Keep this text'
            assert result['diagram_result']['success'] is False
    print('PASS: attack rendered; benign skipped; text failure skipped; fallback preserves explanation.')
    print('Real API requests: 0. Real render attempts: 0.')


def main():
    parser = argparse.ArgumentParser(description='Analyze one new artifact and render attack diagrams.')
    parser.add_argument('--test', action='store_true')
    parser.add_argument('--channel', choices=['email', 'sms', 'url'])
    parser.add_argument('--condition', choices=['A', 'B'], default='B')
    parser.add_argument('--max-repairs', type=int, choices=range(4), default=3)
    args = parser.parse_args()
    if args.test:
        test_pipeline()
        return
    if not args.channel:
        parser.error('Choose --channel email, sms, or url, or use --test.')
    sender = input('Sender: ') if args.channel == 'email' else ''
    subject = input('Subject: ') if args.channel == 'email' else ''
    text = input('Message or URL (one line): ')
    try:
        result = analyze_and_render(args.channel, text, args.condition, sender, subject, args.max_repairs)
    except (ValueError, OSError) as error:
        parser.exit(1, str(error) + '\n')
    analysis = result['text_result']
    if analysis['success']:
        print('Verdict:', analysis['verdict'])
        print('Explanation:', analysis['explanation'])
    else:
        print('Analysis error:', analysis['error'])
    print('Diagram:', result['diagram_status'])
    drawing = result['diagram_result']
    if drawing:
        print('Image:', drawing.get('display_image_path'))
        if drawing.get('notice'):
            print('Notice:', drawing['notice'])
    print('Log:', result['log_path'])


if __name__ == '__main__':
    main()
