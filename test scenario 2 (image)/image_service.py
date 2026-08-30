from PIL import Image

def resize_avatar(path):
    img = Image.open(path)
    return img.resize((128, 128))
