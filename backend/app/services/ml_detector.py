"""Small bundled demonstration text model. Retrain with a labelled corpus before production use."""
import re
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

TRAINING = [
('Your invoice is attached for review. Thank you for your business.',0),
('The meeting has moved to 3 PM. Please see the updated agenda.',0),
('Your monthly statement is now available in your account.',0),
('Can you review the project document before tomorrow?',0),
('Your order has shipped and will arrive on Friday.',0),
('Please find the requested report attached.',0),
('Your password expires today. Verify your account immediately at http://secure-login-example.invalid',1),
('URGENT: Your account will be suspended. Click here to confirm your credentials.',1),
('You have won a prize. Pay a small fee to claim your reward now.',1),
('Invoice overdue. Open the attachment and enable macros to view payment details.',1),
('Your mailbox is full. Sign in now to avoid losing all messages.',1),
('CEO request: urgently transfer funds and keep this confidential.',1),
('Security alert: unusual login detected. Validate your password immediately.',1),
('Update your banking details to receive the pending refund.',1),
]
MODEL=Pipeline([('tfidf',TfidfVectorizer(ngram_range=(1,2),sublinear_tf=True)),('clf',LogisticRegression(max_iter=1000,class_weight='balanced'))])
MODEL.fit([x for x,y in TRAINING],[y for x,y in TRAINING])

def predict(text):
    p=float(MODEL.predict_proba([text or ''])[0][1])
    return {"label":"phishing-like" if p>=.5 else "benign-like","score":round(p*100),"model":"TF-IDF + Logistic Regression (bundled demonstration corpus)","caveat":"Prototype model trained on a tiny illustrative corpus; not suitable as a production security verdict."}
