from funasr import AutoModel

model = AutoModel.from_pretrained("paraformer-zh")
model.transcribe("test.wav", hotwords=[{"text": "阿里云", "weight": 4}])
