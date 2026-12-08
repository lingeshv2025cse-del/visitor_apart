const mongoose = require('mongoose');

let userSchema=mongoose.Schema({

    name:{
        type:String,
        required:[true,"Name is required"],
        minlength:[3,"Atleast 3 characters are required"]
    },

    email:{
        type:String,
        unique:true,
        required:[true,"Email is mandatory"]
    },

    password:{
        type:String,
        required:[true,"Password is required"],
        minlength:[8,"Minimum 8 characters are required"]
    },

    phone:{
        type:String,
        required:[true,"Phone number is mandatory"]
    },

    role:{
        type:String,
        required:[true,"Role is mandatory"],
        enum:["user","admin"]
    }

},{timestamps:true})

let userModel=mongoose.model("users",userSchema)

module.exports=userModel;